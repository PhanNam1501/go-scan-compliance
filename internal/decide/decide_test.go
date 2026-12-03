package decide

import (
	"os"
	"path/filepath"
	"testing"

	"go-scan-compliance/internal/benchmark"
)

const testXML = `<?xml version="1.0" encoding="utf-8"?>
<ITEMLIST>
  <ITEM><XID>100</XID><PARENT>-1</PARENT><NAME>4 Host Based Firewall</NAME></ITEM>
  <ITEM><XID>110</XID><PARENT>100</PARENT><NAME>4.1 Configure UncomplicatedFirewall</NAME></ITEM>
  <ITEM><XID>111</XID><PARENT>110</PARENT><NAME>4.1.1 Ensure ufw is installed</NAME><SOLUTION>x</SOLUTION></ITEM>
  <ITEM><XID>120</XID><PARENT>100</PARENT><NAME>4.2 Configure nftables</NAME></ITEM>
  <ITEM><XID>121</XID><PARENT>120</PARENT><NAME>4.2.1 Ensure nftables is installed</NAME><SOLUTION>x</SOLUTION></ITEM>
  <ITEM><XID>200</XID><PARENT>-1</PARENT><NAME>1 Initial Setup</NAME></ITEM>
  <ITEM><XID>201</XID><PARENT>200</PARENT><NAME>1.1.1.1 Ensure cramfs is not available</NAME><SOLUTION>x</SOLUTION></ITEM>
</ITEMLIST>
`

func testTree(t *testing.T) *benchmark.Tree {
	t.Helper()
	path := filepath.Join(t.TempDir(), "benchmark.xml")
	if err := os.WriteFile(path, []byte(testXML), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := benchmark.LoadTree(path)
	if err != nil {
		t.Fatalf("LoadTree: %v", err)
	}
	return tree
}

func testRules() []benchmark.Rule {
	return []benchmark.Rule{
		{XID: "111", Number: "4.1.1", Title: "Ensure ufw is installed"},
		{XID: "121", Number: "4.2.1", Title: "Ensure nftables is installed"},
		{XID: "201", Number: "1.1.1.1", Title: "Ensure cramfs is not available"},
	}
}

func testConflicts(t *testing.T, yamlText string) *Conflicts {
	t.Helper()
	path := filepath.Join(t.TempDir(), "conflicts.yml")
	if err := os.WriteFile(path, []byte(yamlText), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConflicts(path)
	if err != nil {
		t.Fatalf("LoadConflicts: %v", err)
	}
	return c
}

const firewallConflicts = `
conflict_groups:
  - name: firewall-backend
    branches:
      - id: "4.1"
        label: ufw
      - id: "4.2"
        label: nftables
    fact: firewall.active_backend
    default: ufw
`

func allAuto(string) string { return "AUTO" }

func byNumber(decisions []Decision) map[string]Decision {
	m := map[string]Decision{}
	for _, d := range decisions {
		m[d.Number] = d
	}
	return m
}

func TestDefaultChoiceSkipsLosingBranch(t *testing.T) {
	conflicts := testConflicts(t, firewallConflicts)
	policy := &Policy{BranchPreferences: map[string]string{}}

	decisions, err := Decide(testRules(), testTree(t), conflicts, policy, Facts{}, allAuto)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	m := byNumber(decisions)

	if m["4.1.1"].Status != Auto {
		t.Errorf("4.1.1 = %s, want AUTO (winning branch)", m["4.1.1"].Status)
	}
	if m["4.2.1"].Status != Skip {
		t.Errorf("4.2.1 = %s, want SKIP (losing branch)", m["4.2.1"].Status)
	}
	if m["1.1.1.1"].Status != Auto {
		t.Errorf("1.1.1.1 = %s, want AUTO (outside the group)", m["1.1.1.1"].Status)
	}
	if m["1.1.1.1"].Group != "" {
		t.Errorf("1.1.1.1 group = %q, want empty", m["1.1.1.1"].Group)
	}
}

func TestFactsChooseRunningBackend(t *testing.T) {
	conflicts := testConflicts(t, firewallConflicts)
	policy := &Policy{BranchPreferences: map[string]string{}}
	facts := Facts{"firewall.active_backend": "nftables"}

	decisions, err := Decide(testRules(), testTree(t), conflicts, policy, facts, allAuto)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	m := byNumber(decisions)

	if m["4.2.1"].Status != Auto {
		t.Errorf("4.2.1 = %s, want AUTO (server runs nftables)", m["4.2.1"].Status)
	}
	if m["4.1.1"].Status != Skip {
		t.Errorf("4.1.1 = %s, want SKIP", m["4.1.1"].Status)
	}
}

func TestFactsConflictForcesManual(t *testing.T) {
	conflicts := testConflicts(t, firewallConflicts)
	policy := &Policy{BranchPreferences: map[string]string{}}
	facts := Facts{"firewall.active_backend": "conflict"}

	decisions, err := Decide(testRules(), testTree(t), conflicts, policy, facts, allAuto)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	m := byNumber(decisions)

	for _, number := range []string{"4.1.1", "4.2.1"} {
		if m[number].Status != Manual {
			t.Errorf("%s = %s, want MANUAL (unresolved conflict)", number, m[number].Status)
		}
	}
	// Rules outside the group are unaffected.
	if m["1.1.1.1"].Status != Auto {
		t.Errorf("1.1.1.1 = %s, want AUTO", m["1.1.1.1"].Status)
	}
}

func TestPolicyOverridesDefault(t *testing.T) {
	conflicts := testConflicts(t, firewallConflicts)
	policy := &Policy{BranchPreferences: map[string]string{"firewall-backend": "nftables"}}

	decisions, err := Decide(testRules(), testTree(t), conflicts, policy, Facts{}, allAuto)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	m := byNumber(decisions)

	if m["4.2.1"].Status != Auto {
		t.Errorf("4.2.1 = %s, want AUTO (policy prefers nftables)", m["4.2.1"].Status)
	}
	if m["4.1.1"].Status != Skip {
		t.Errorf("4.1.1 = %s, want SKIP", m["4.1.1"].Status)
	}
}

func TestPolicyRejectsUnknownBranchLabel(t *testing.T) {
	conflicts := testConflicts(t, firewallConflicts)
	policy := &Policy{BranchPreferences: map[string]string{"firewall-backend": "iptables"}}

	_, err := Decide(testRules(), testTree(t), conflicts, policy, Facts{}, allAuto)
	if err == nil {
		t.Fatal("Decide succeeded, want error for unknown policy branch label")
	}
}

func TestScriptManualAndMissingStayManual(t *testing.T) {
	conflicts := testConflicts(t, firewallConflicts)
	policy := &Policy{BranchPreferences: map[string]string{}}
	scriptStatus := func(number string) string {
		if number == "1.1.1.1" {
			return "MANUAL"
		}
		if number == "4.1.1" {
			return "" // never generated
		}
		return "AUTO"
	}

	decisions, err := Decide(testRules(), testTree(t), conflicts, policy, Facts{}, scriptStatus)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	m := byNumber(decisions)

	if m["1.1.1.1"].Status != Manual {
		t.Errorf("1.1.1.1 = %s, want MANUAL (script is MANUAL)", m["1.1.1.1"].Status)
	}
	if m["4.1.1"].Status != Manual {
		t.Errorf("4.1.1 = %s, want MANUAL (no script, even on winning branch)", m["4.1.1"].Status)
	}
}

func TestLoadConflictsValidation(t *testing.T) {
	for name, yamlText := range map[string]string{
		"unnamed group":   "conflict_groups:\n  - branches:\n      - {id: a, label: x}\n      - {id: b, label: y}\n",
		"one branch only": "conflict_groups:\n  - name: g\n    branches:\n      - {id: a, label: x}\n",
		"missing label":   "conflict_groups:\n  - name: g\n    branches:\n      - {id: a}\n      - {id: b, label: y}\n",
		"duplicate label": "conflict_groups:\n  - name: g\n    branches:\n      - {id: a, label: x}\n      - {id: b, label: x}\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "conflicts.yml")
			if err := os.WriteFile(path, []byte(yamlText), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConflicts(path); err == nil {
				t.Fatal("LoadConflicts succeeded, want validation error")
			}
		})
	}
}
