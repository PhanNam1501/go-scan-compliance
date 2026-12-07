package plan

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"go-scan-compliance/internal/benchmark"
	"go-scan-compliance/internal/decide"
	"go-scan-compliance/internal/target"
)

// Cmd is the plan subcommand; register it on the root command.
var Cmd = &cobra.Command{
	Use:   "plan",
	Short: "Build a remediation plan: AUTO/MANUAL/SKIP per rule, with reasons",
	Long: `Read the benchmark tree, conflicts.yml, policy.yml and optionally a facts
probe file, then decide for every rule whether it runs (AUTO), is skipped
because a conflicting alternative was chosen (SKIP), or needs a human (MANUAL).

Writes plan.md (human review) and plan.json (machine input for later phases)
into --out. This command changes nothing on any server; it only plans.`,
	Example: `  go-scan-compliance plan
  go-scan-compliance plan --facts facts.json --out plan`,
	RunE: runPlan,
}

func init() {
	f := Cmd.Flags()
	f.String("benchmark", "ubuntu_22.04", "Benchmark name; resolves xml/config under benchmarks/<name>/ and fixes/<name>/")
	f.String("common", "benchmarks/common", "Shared config directory; the per-benchmark config overrides it")
	f.String("facts", "", "Optional facts JSON file (flat key -> value map) from a server probe")
	f.String("fixes", "", "Directory of generated fix scripts, for reading STATUS lines (default: fixes/<benchmark>)")
	f.String("out", "plan", "Output directory for plan.md and plan.json")
}

// scriptInfo is what plan knows about one generated script.
type scriptInfo struct {
	Status   string
	Filename string
}

// scriptStatuses scans the fixes directory and maps rule number -> script info
// by reading the second line of every <number>_<title>.sh script.
func scriptStatuses(fixesDir string) (map[string]scriptInfo, error) {
	statuses := map[string]scriptInfo{}
	entries, err := os.ReadDir(fixesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return statuses, nil
		}
		return nil, fmt.Errorf("read fixes dir %s: %w", fixesDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".sh") || name == "fix-all.sh" {
			continue
		}
		number, _, _ := strings.Cut(name, "_")
		data, err := os.ReadFile(filepath.Join(fixesDir, name))
		if err != nil {
			return nil, fmt.Errorf("read script %s: %w", name, err)
		}
		lines := strings.SplitN(string(data), "\n", 3)
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "# STATUS:") {
				statuses[number] = scriptInfo{
					Status:   strings.TrimSpace(strings.TrimPrefix(line, "# STATUS:")),
					Filename: name,
				}
				break
			}
		}
	}
	return statuses, nil
}

func loadFacts(path string) (decide.Facts, error) {
	facts := decide.Facts{}
	if path == "" {
		return facts, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read facts %s: %w", path, err)
	}
	// Accept both the envelope written by the facts command
	// ({"host": ..., "facts": {...}}) and a flat hand-written key->value map.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse facts %s: %w", path, err)
	}
	if env, ok := raw["facts"]; ok {
		if err := json.Unmarshal(env, &facts); err != nil {
			return nil, fmt.Errorf("parse facts envelope %s: %w", path, err)
		}
		return facts, nil
	}
	if err := json.Unmarshal(data, &facts); err != nil {
		return nil, fmt.Errorf("parse facts %s: %w", path, err)
	}
	return facts, nil
}

// loadOptionalFile loads conflicts/policy but treats a missing file as empty
// configuration rather than an error, since both are optional inputs.
func loadOptional[T any](path string, load func(string) (*T, error)) (*T, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		path = ""
	}
	return load(path)
}

type planJSON struct {
	GeneratedAt string            `json:"generated_at"`
	Benchmark   string            `json:"benchmark"`
	Counts      map[string]int    `json:"counts"`
	Decisions   []decide.Decision `json:"decisions"`
}

func writePlan(outDir, benchPath string, decisions []decide.Decision) (string, string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", "", fmt.Errorf("create %s: %w", outDir, err)
	}

	counts := map[string]int{}
	for _, d := range decisions {
		counts[string(d.Status)]++
	}

	jsonPath := filepath.Join(outDir, "plan.json")
	payload := planJSON{
		GeneratedAt: time.Now().Format(time.RFC3339),
		Benchmark:   benchPath,
		Counts:      counts,
		Decisions:   decisions,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", "", fmt.Errorf("encode plan.json: %w", err)
	}
	if err := os.WriteFile(jsonPath, data, 0o644); err != nil {
		return "", "", fmt.Errorf("write %s: %w", jsonPath, err)
	}

	mdPath := filepath.Join(outDir, "plan.md")
	var b strings.Builder
	fmt.Fprintf(&b, "# Remediation plan\n\nGenerated %s from `%s`\n\n", payload.GeneratedAt, benchPath)
	grouped := decide.ByStatus(decisions)
	titles := map[decide.Status]string{
		decide.Auto:   "AUTO — will run",
		decide.Manual: "MANUAL — needs a human",
		decide.Skip:   "SKIP — excluded by conflict resolution",
	}
	for _, status := range decide.StatusOrder {
		rules := grouped[status]
		fmt.Fprintf(&b, "## %s (%d)\n\n", titles[status], len(rules))
		if len(rules) == 0 {
			b.WriteString("none\n\n")
			continue
		}
		b.WriteString("| Rule | Title | Reason |\n|------|-------|--------|\n")
		for _, d := range rules {
			reason := strings.ReplaceAll(d.Reason, "|", "\\|")
			fmt.Fprintf(&b, "| %s | %s | %s |\n", d.Number, d.Title, reason)
		}
		b.WriteString("\n")
	}
	if err := os.WriteFile(mdPath, []byte(b.String()), 0o644); err != nil {
		return "", "", fmt.Errorf("write %s: %w", mdPath, err)
	}
	return jsonPath, mdPath, nil
}



func runPlan(cmd *cobra.Command, args []string) error {
	flags := cmd.Flags()
	benchName, _ := flags.GetString("benchmark")
	commonDir, _ := flags.GetString("common")
	factsPath, _ := flags.GetString("facts")
	fixesDir, _ := flags.GetString("fixes")

	paths := target.Resolve(benchName)
	benchPath := paths.XML
	configDir := paths.ConfigDir
	if fixesDir == "" {
		fixesDir = paths.FixesDir
	}
	outDir, _ := flags.GetString("out")

	rules, err := benchmark.Load(benchPath)
	if err != nil {
		return err
	}
	tree, err := benchmark.LoadTree(benchPath)
	if err != nil {
		return err
	}

	// Shared config first, per-benchmark config layered on top of it.
	commonConflicts, err := loadOptional(filepath.Join(commonDir, "conflicts.yml"), decide.LoadConflicts)
	if err != nil {
		return err
	}
	benchConflicts, err := loadOptional(filepath.Join(configDir, "conflicts.yml"), decide.LoadConflicts)
	if err != nil {
		return err
	}
	conflicts := decide.MergeConflicts(commonConflicts, benchConflicts)

	commonPolicy, err := loadOptional(filepath.Join(commonDir, "policy.yml"), decide.LoadPolicy)
	if err != nil {
		return err
	}
	benchPolicy, err := loadOptional(filepath.Join(configDir, "policy.yml"), decide.LoadPolicy)
	if err != nil {
		return err
	}
	policy := decide.MergePolicy(commonPolicy, benchPolicy)
	facts, err := loadFacts(factsPath)
	if err != nil {
		return err
	}
	statuses, err := scriptStatuses(fixesDir)
	if err != nil {
		return err
	}

	decisions, err := decide.Decide(rules, tree, conflicts, policy, facts, func(number string) string {
		return statuses[number].Status
	})
	if err != nil {
		return err
	}

	jsonPath, mdPath, err := writePlan(outDir, benchPath, decisions)
	if err != nil {
		return err
	}
	applyPath, err := writeApplyScript(outDir, benchName, decisions, statuses)
	if err != nil {
		return err
	}
	log.Printf("executable plan: %s", applyPath)

	counts := map[string]int{}
	for _, d := range decisions {
		counts[string(d.Status)]++
	}
	fmt.Printf("%d rules: %d AUTO, %d MANUAL, %d SKIP\n",
		len(decisions), counts["AUTO"], counts["MANUAL"], counts["SKIP"])
	fmt.Printf("review: %s\n", filepath.ToSlash(mdPath))
	log.Printf("machine-readable plan: %s", filepath.ToSlash(jsonPath))
	return nil
}
