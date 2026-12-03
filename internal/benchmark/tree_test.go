package benchmark

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTreeBenchmark(t *testing.T, xml string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "benchmark.xml")
	if err := os.WriteFile(path, []byte(xml), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const treeTestXML = `<?xml version="1.0" encoding="utf-8"?>
<ITEMLIST>
  <ITEM>
    <XID>100</XID>
    <PARENT>-1</PARENT>
    <NAME>4 Host Based Firewall</NAME>
  </ITEM>
  <ITEM>
    <XID>110</XID>
    <PARENT>100</PARENT>
    <NAME>4.1 Configure UncomplicatedFirewall</NAME>
  </ITEM>
  <ITEM>
    <XID>111</XID>
    <PARENT>110</PARENT>
    <NAME>4.1.1 Ensure ufw is installed</NAME>
    <SOLUTION>apt install ufw</SOLUTION>
  </ITEM>
  <ITEM>
    <XID>120</XID>
    <PARENT>100</PARENT>
    <NAME>4.2 Configure nftables</NAME>
  </ITEM>
  <ITEM>
    <XID>121</XID>
    <PARENT>120</PARENT>
    <NAME>4.2.1 Ensure nftables is installed</NAME>
    <SOLUTION>apt install nftables</SOLUTION>
  </ITEM>
  <ITEM>
    <XID>200</XID>
    <PARENT>-1</PARENT>
    <NAME>1 Initial Setup</NAME>
  </ITEM>
  <ITEM>
    <XID>201</XID>
    <PARENT>200</PARENT>
    <NAME>1.1.1.1 Ensure cramfs kernel module is not available</NAME>
    <SOLUTION>modprobe</SOLUTION>
  </ITEM>
</ITEMLIST>
`

func TestAncestorsWalksUpToRoot(t *testing.T) {
	tree, err := LoadTree(writeTreeBenchmark(t, treeTestXML))
	if err != nil {
		t.Fatalf("LoadTree: %v", err)
	}

	got, err := tree.Ancestors("111")
	if err != nil {
		t.Fatalf("Ancestors: %v", err)
	}
	want := []string{"4", "4.1"}
	if len(got) != len(want) {
		t.Fatalf("Ancestors = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Ancestors = %v, want %v", got, want)
		}
	}
}

func TestUnderBranchMembership(t *testing.T) {
	tree, err := LoadTree(writeTreeBenchmark(t, treeTestXML))
	if err != nil {
		t.Fatalf("LoadTree: %v", err)
	}

	cases := []struct {
		xid, section string
		want         bool
	}{
		{"111", "4.1", true},   // ufw rule under ufw branch
		{"111", "4.2", false},  // ufw rule is not under nftables branch
		{"121", "4.2", true},   // nftables rule under nftables branch
		{"121", "4.1", false},  // nftables rule is not under ufw branch
		{"201", "4.1", false},  // rule in another section belongs nowhere here
		{"201", "1", true},     // but does belong to section 1
		{"999", "4.1", false},  // unknown xid
	}
	for _, c := range cases {
		if got := tree.Under(c.xid, c.section); got != c.want {
			t.Errorf("Under(%q, %q) = %v, want %v", c.xid, c.section, got, c.want)
		}
	}
}

func TestAncestorsDetectsCycle(t *testing.T) {
	xml := `<?xml version="1.0" encoding="utf-8"?>
<ITEMLIST>
  <ITEM><XID>1</XID><PARENT>2</PARENT><NAME>1.1 a</NAME><SOLUTION>x</SOLUTION></ITEM>
  <ITEM><XID>2</XID><PARENT>1</PARENT><NAME>1.2 b</NAME><SOLUTION>x</SOLUTION></ITEM>
</ITEMLIST>
`
	tree, err := LoadTree(writeTreeBenchmark(t, xml))
	if err != nil {
		t.Fatalf("LoadTree: %v", err)
	}
	if _, err := tree.Ancestors("1"); err == nil {
		t.Fatal("Ancestors succeeded, want parent cycle error")
	}
}

func TestUnderFallsBackToNumberPrefixWhenUnlinked(t *testing.T) {
	// An item without a parent chain still matches its own number prefix.
	xml := `<?xml version="1.0" encoding="utf-8"?>
<ITEMLIST>
  <ITEM><XID>1</XID><PARENT>-1</PARENT><NAME>4.1.1 Ensure ufw is installed</NAME><SOLUTION>x</SOLUTION></ITEM>
</ITEMLIST>
`
	tree, err := LoadTree(writeTreeBenchmark(t, xml))
	if err != nil {
		t.Fatalf("LoadTree: %v", err)
	}
	if !tree.Under("1", "4.1") {
		t.Error("Under(1, 4.1) = false, want true via own-number prefix")
	}
	if tree.Under("1", "4.2") {
		t.Error("Under(1, 4.2) = true, want false")
	}
}
