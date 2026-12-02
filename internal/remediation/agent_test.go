package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go-scan-compliance/internal/benchmark"
)

func TestExtractScriptAddsShebangAndNormalizesLineEndings(t *testing.T) {
	out := "explanation\r\n```bash\r\n\r\necho hello\r\n```\r\n"
	script, err := extractScript(out)
	if err != nil {
		t.Fatalf("extractScript: %v", err)
	}
	want := "#!/usr/bin/env bash\necho hello\n"
	if script != want {
		t.Fatalf("script = %q, want %q", script, want)
	}
}

func TestExtractScriptPrefersBlockWithShebang(t *testing.T) {
	out := "```bash\necho first\n```\n\n```bash\n#!/usr/bin/env bash\necho second\n```\n"
	script, err := extractScript(out)
	if err != nil {
		t.Fatalf("extractScript: %v", err)
	}
	want := "#!/usr/bin/env bash\necho second\n"
	if script != want {
		t.Fatalf("script = %q, want %q", script, want)
	}
}

func TestExtractScriptRejectsOutputWithoutCodeBlock(t *testing.T) {
	_, err := extractScript("no fenced script here")
	if err == nil {
		t.Fatal("extractScript succeeded, want no bash block error")
	}
	if !strings.Contains(err.Error(), "no ```bash block") {
		t.Fatalf("error = %v, want no bash block", err)
	}
}

func TestStatusOf(t *testing.T) {
	if got := statusOf("#!/usr/bin/env bash\n# STATUS: MANUAL\necho manual\n"); got != Manual {
		t.Fatalf("statusOf manual = %q, want %q", got, Manual)
	}
	if got := statusOf("#!/usr/bin/env bash\n# STATUS: AUTO\necho auto\n"); got != Auto {
		t.Fatalf("statusOf auto = %q, want %q", got, Auto)
	}
	if got := statusOf("#!/usr/bin/env bash\necho implicit auto\n"); got != Auto {
		t.Fatalf("statusOf missing marker = %q, want %q", got, Auto)
	}
}

func TestFileNameSlugifiesTitle(t *testing.T) {
	rule := benchmark.Rule{Number: "1.1.1.7", Title: "Ensure UDF kernel module is not available"}
	want := "1.1.1.7_ensure-udf-kernel-module-is-not-available.sh"
	if got := fileName(rule); got != want {
		t.Fatalf("fileName = %q, want %q", got, want)
	}
}

func TestFileNameRemovesPathSeparatorsFromSlug(t *testing.T) {
	rule := benchmark.Rule{Number: "1.2.3", Title: `A/B\\C: D?`}
	got := fileName(rule)
	if strings.ContainsAny(got, `/\\`) {
		t.Fatalf("fileName contains a path separator: %q", got)
	}
	want := "1.2.3_a-b-c-d.sh"
	if got != want {
		t.Fatalf("fileName = %q, want %q", got, want)
	}
}

func TestFileNameTruncatesSlug(t *testing.T) {
	rule := benchmark.Rule{Number: "1.2.3", Title: strings.Repeat("a", 100)}
	want := "1.2.3_" + strings.Repeat("a", 60) + ".sh"
	if got := fileName(rule); got != want {
		t.Fatalf("fileName length/content mismatch: got %q, want %q", got, want)
	}
}

func TestLastLine(t *testing.T) {
	if got := lastLine("first\nsecond\n"); got != "second" {
		t.Fatalf("lastLine multiline = %q, want second", got)
	}
	if got := lastLine(""); got != "" {
		t.Fatalf("lastLine empty = %q, want empty", got)
	}
}

func TestWriteRunAllIncludesAutoAndListsManual(t *testing.T) {
	dir := t.TempDir()
	scripts := []Script{
		{FileName: "auto.sh", Status: Auto},
		{FileName: "manual.sh", Status: Manual},
	}

	path, err := WriteRunAll(dir, "fix", scripts)
	if err != nil {
		t.Fatalf("WriteRunAll: %v", err)
	}
	if path != filepath.Join(dir, "fix-all.sh") {
		t.Fatalf("path = %q, want %q", path, filepath.Join(dir, "fix-all.sh"))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, `run "auto.sh"`) {
		t.Errorf("run-all does not run auto.sh:\n%s", content)
	}
	if strings.Contains(content, `run "manual.sh"`) {
		t.Errorf("run-all unexpectedly runs manual.sh:\n%s", content)
	}
	if !strings.Contains(content, `echo "  manual.sh"`) {
		t.Errorf("run-all does not list manual.sh as manual:\n%s", content)
	}
}
