package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCopySkillsWritesProjectSkills(t *testing.T) {
	dir := t.TempDir()
	if err := copySkills(dir); err != nil {
		t.Fatalf("copySkills: %v", err)
	}

	root := filepath.Join(dir, ".devin", "skills")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read skills dir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("no skills copied")
	}

	for _, name := range []string{"script-contract", "ubuntu-2204-hardening", "vm-safety"} {
		data, err := os.ReadFile(filepath.Join(root, name, "SKILL.md"))
		if err != nil {
			t.Fatalf("skill %s not copied: %v", name, err)
		}
		if !strings.Contains(string(data), "name: "+name) {
			t.Fatalf("skill %s frontmatter missing its name", name)
		}
	}
}
