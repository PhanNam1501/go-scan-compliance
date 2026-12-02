package benchmark

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestBenchmark(t *testing.T, ruleName string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "benchmark.xml")
	xml := `<?xml version="1.0" encoding="utf-8"?>
<ITEMLIST>
  <ITEM>
    <NAME>` + ruleName + `</NAME>
    <LEVEL>1</LEVEL>
    <SOLUTION>remediate</SOLUTION>
    <DISABLED>false</DISABLED>
  </ITEM>
</ITEMLIST>
`
	if err := os.WriteFile(path, []byte(xml), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadAcceptsNumericDottedRuleNumber(t *testing.T) {
	rules, err := Load(writeTestBenchmark(t, "1.1.1.1 Ensure cramfs kernel module is not available"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(rules) != 1 || rules[0].Number != "1.1.1.1" {
		t.Fatalf("unexpected rules: %#v", rules)
	}
}

func TestLoadRejectsInvalidRuleNumbers(t *testing.T) {
	for _, name := range []string{
		"../../tmp/evil Fake rule",
		`..\..\tmp\evil Fake rule`,
		"1..2 Fake rule",
		"1.2/../evil Fake rule",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeTestBenchmark(t, name))
			if err == nil {
				t.Fatal("Load succeeded, want invalid rule number error")
			}
			if !strings.Contains(err.Error(), "invalid number") {
				t.Fatalf("Load error = %v, want invalid number", err)
			}
		})
	}
}

func TestLoadParsesFieldsAndSkipsDisabledOrSolutionlessRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "benchmark.xml")
	xml := `<?xml version="1.0" encoding="utf-8"?>
<ITEMLIST>
  <ITEM>
    <XID>1001</XID>
    <PARENT>1000</PARENT>
    <NAME>1.2.3 Ensure test configuration</NAME>
    <LEVEL>2</LEVEL>
    <SOLUTION>apply the fix</SOLUTION>
    <DISABLED>false</DISABLED>
  </ITEM>
  <ITEM>
    <NAME>9.9.9 Disabled rule</NAME>
    <LEVEL>1</LEVEL>
    <SOLUTION>apply the fix</SOLUTION>
    <DISABLED>true</DISABLED>
  </ITEM>
  <ITEM>
    <NAME>9.9.8 No solution rule</NAME>
    <LEVEL>1</LEVEL>
    <SOLUTION>   </SOLUTION>
    <DISABLED>false</DISABLED>
  </ITEM>
</ITEMLIST>
`
	if err := os.WriteFile(path, []byte(xml), 0o600); err != nil {
		t.Fatal(err)
	}

	rules, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("got %d rules, want 1: %#v", len(rules), rules)
	}
	got := rules[0]
	if got.Number != "1.2.3" || got.Title != "Ensure test configuration" || got.Name != "1.2.3 Ensure test configuration" {
		t.Fatalf("unexpected parsed name fields: %#v", got)
	}
	if got.XID != "1001" || got.Parent != "1000" || got.Level != "2" || got.Solution != "apply the fix" {
		t.Fatalf("unexpected parsed metadata: %#v", got)
	}
}
