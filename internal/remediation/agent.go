package remediation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go-scan-compliance/internal/benchmark"
	"go-scan-compliance/internal/workerpool"
)

type Status string

const (
	// Auto: the script applies the fix without human input.
	Auto Status = "AUTO"
	// Manual: the fix needs a site-specific decision; the script only prints the steps and exits 2.
	Manual Status = "MANUAL"
)

type Script struct {
	FileName string
	Status   Status
	// Existing is true when the script was already in OutDir and the agent did not regenerate it.
	Existing bool
}

var (
	codeBlockRe = regexp.MustCompile("(?s)```(?:bash|sh)?[ \t]*\r?\n(.*?)```")
	slugRe      = regexp.MustCompile(`[^a-z0-9]+`)
)

const promptTemplate = `You are a Linux hardening engineer working on CIS Ubuntu Linux 22.04 LTS.
Write ONE bash remediation script for the rule below, based on the benchmark remediation text.

Requirements:
- Line 1: #!/usr/bin/env bash
- Line 2 exactly "# STATUS: AUTO" if the script applies the fix with no human input, or exactly
  "# STATUS: MANUAL" if the fix needs a site-specific decision (re-partitioning, choosing a firewall,
  placeholders such as <device> or <username>, removing a service the site may need).
  A MANUAL script must not change the system: it prints the manual steps and exits 2.
- Exit 1 if not run as root. Be idempotent. Never reboot.
- On success print "[DONE] %[1]s" as the last line.
- Output ONLY the script in a single ` + "```bash" + ` fenced block. Do not use any tools and do not create files.

Rule: %[2]s
Level: %[3]s
Benchmark remediation:
%[4]s
`

// Agent is the handler every worker runs: it asks Devin (devin -p) to write the
// fix script for one rule, checks it with bash -n and writes it to OutDir.
type Agent struct {
	OutDir   string
	DevinBin string
	Model    string
	Timeout  time.Duration
	Retries  int
	Force    bool
}

func (a Agent) Handle(ctx context.Context, r benchmark.Rule) (Script, error) {
	name := fileName(r)
	path := filepath.Join(a.OutDir, name)
	id := workerpool.WorkerID(ctx)

	if !a.Force {
		if data, err := os.ReadFile(path); err == nil {
			log.Printf("agent-%d %s: already generated, skip", id, r.Number)
			return Script{FileName: name, Status: statusOf(string(data)), Existing: true}, nil
		}
	}

	prompt := fmt.Sprintf(promptTemplate, r.Number, r.Name, r.Level, strings.TrimSpace(r.Solution))
	var lastErr error
	for attempt := 1; attempt <= a.Retries+1 && ctx.Err() == nil; attempt++ {
		log.Printf("agent-%d %s: asking devin (attempt %d)", id, r.Number, attempt)
		start := time.Now()

		script, err := a.generate(ctx, prompt)
		if err != nil {
			lastErr = err
			log.Printf("agent-%d %s: %v", id, r.Number, err)
			continue
		}
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			return Script{FileName: name}, fmt.Errorf("write %s: %w", name, err)
		}
		status := statusOf(script)
		log.Printf("agent-%d %s: %s in %s", id, r.Number, status, time.Since(start).Round(time.Second))
		return Script{FileName: name, Status: status}, nil
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	return Script{FileName: name}, lastErr
}

func (a Agent) generate(ctx context.Context, prompt string) (string, error) {
	out, err := a.ask(ctx, prompt)
	if err != nil {
		return "", err
	}
	script, err := extractScript(out)
	if err != nil {
		return "", err
	}
	if err := checkSyntax(ctx, script); err != nil {
		return "", err
	}
	return script, nil
}

func (a Agent) ask(ctx context.Context, prompt string) (string, error) {
	// Empty workspace so the agent only sees the prompt.
	dir, err := os.MkdirTemp("", "genfix-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)

	promptFile := filepath.Join(dir, "prompt.txt")
	if err := os.WriteFile(promptFile, []byte(prompt), 0o600); err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(ctx, a.Timeout)
	defer cancel()

	args := []string{"-p", "--respect-workspace-trust", "false", "--permission-mode", "auto", "--prompt-file", promptFile}
	if a.Model != "" {
		args = append(args, "--model", a.Model)
	}
	cmd := exec.CommandContext(ctx, a.DevinBin, args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("devin: %w: %s", err, lastLine(stderr.String()))
	}
	return stdout.String(), nil
}

func extractScript(out string) (string, error) {
	matches := codeBlockRe.FindAllStringSubmatch(out, -1)
	if len(matches) == 0 {
		return "", errors.New("devin returned no ```bash block")
	}
	script := matches[0][1]
	for _, m := range matches {
		if strings.HasPrefix(strings.TrimSpace(m[1]), "#!") {
			script = m[1]
			break
		}
	}
	script = strings.TrimSpace(strings.ReplaceAll(script, "\r\n", "\n")) + "\n"
	if !strings.HasPrefix(script, "#!") {
		script = "#!/usr/bin/env bash\n" + script
	}
	return script, nil
}

func checkSyntax(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "bash", "-n")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("bash -n failed: %s", lastLine(stderr.String()))
	}
	return nil
}

func statusOf(script string) Status {
	if strings.Contains(script, "# STATUS: MANUAL") {
		return Manual
	}
	return Auto
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

func fileName(r benchmark.Rule) string {
	slug := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(r.Title), "-"), "-")
	if len(slug) > 60 {
		slug = strings.Trim(slug[:60], "-")
	}
	return r.Number + "_" + slug + ".sh"
}

// WriteRunAll writes fix-all.sh, which runs the AUTO scripts in benchmark order
// and lists the MANUAL ones.
func WriteRunAll(outDir string, scripts []Script) (string, error) {
	var b strings.Builder
	b.WriteString(`#!/usr/bin/env bash
# Generated by go-scan-compliance/cmd/genfix: runs every AUTO remediation script in benchmark order.

if [ "$(id -u)" -ne 0 ]; then echo "must run as root" >&2; exit 1; fi

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG="${LOG:-$DIR/fix-all.log}"
: > "$LOG"
pass=0
failed=()

run() {
	echo "==> $1"
	echo "===== $1 =====" >> "$LOG"
	if bash "$DIR/$1" >> "$LOG" 2>&1; then
		pass=$((pass + 1))
	else
		rc=$?
		failed+=("$1 (exit $rc)")
		echo "    FAILED (exit $rc, see $LOG)"
	fi
}

`)
	var manual []Script
	for _, s := range scripts {
		if s.Status != Auto {
			manual = append(manual, s)
			continue
		}
		fmt.Fprintf(&b, "run %q\n", s.FileName)
	}
	b.WriteString("\necho \"done: $pass ok, ${#failed[@]} failed\"\n")
	if len(manual) > 0 {
		b.WriteString("echo \"not run, needs manual action:\"\n")
		for _, s := range manual {
			fmt.Fprintf(&b, "echo %q\n", "  "+s.FileName)
		}
	}
	b.WriteString(`if [ ${#failed[@]} -gt 0 ]; then
	echo "FAILED scripts:"
	printf '  %s\n' "${failed[@]}"
	exit 1
fi
`)

	path := filepath.Join(outDir, "fix-all.sh")
	return path, os.WriteFile(path, []byte(b.String()), 0o755)
}
