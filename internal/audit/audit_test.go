package audit

import (
	"bytes"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func escapeXML(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func auditItem(t *testing.T, name, solution string, disabled bool, settings string) string {
	t.Helper()
	return "<ITEM>" +
		"<NAME>" + escapeXML(t, name) + "</NAME>" +
		"<SOLUTION>" + escapeXML(t, solution) + "</SOLUTION>" +
		"<DISABLED>" + map[bool]string{true: "true", false: "false"}[disabled] + "</DISABLED>" +
		"<SETTINGS>" + escapeXML(t, settings) + "</SETTINGS>" +
		"</ITEM>"
}

func writeAuditXML(t *testing.T, items ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "benchmark.xml")
	doc := `<?xml version="1.0" encoding="utf-8"?><ITEMLIST>` + strings.Join(items, "") + `</ITEMLIST>`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadParsesCommandsAndSkipsDisabledOrSolutionlessRules(t *testing.T) {
	commands := `<commands>
		<cmd><NAME>  echo PASS  </NAME><EXPECT>.*PASS.*</EXPECT><INVERT>false</INVERT><DESCRIPTION>pass check</DESCRIPTION></cmd>
		<cmd><NAME>echo FAIL</NAME><EXPECT>.*FAIL.*</EXPECT><INVERT>true</INVERT><DESCRIPTION>inverted check</DESCRIPTION></cmd>
	</commands>`
	settings := `<ITEMS>
		<ITEM><NAME>COMMANDEXECUTEREQUIREONE</NAME><VALUE>true</VALUE></ITEM>
		<ITEM><NAME>COMMANDEXECUTE</NAME><VALUE>` + escapeXML(t, commands) + `</VALUE></ITEM>
	</ITEMS>`

	path := writeAuditXML(t,
		auditItem(t, "1.2.3 Ensure test thing", "remediate", false, settings),
		auditItem(t, "9.9.9 Disabled rule", "remediate", true, settings),
		auditItem(t, "9.9.8 No solution rule", "", false, settings),
	)

	checks, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(checks) != 1 {
		t.Fatalf("got %d checks, want 1: %#v", len(checks), checks)
	}

	got := checks[0]
	if got.Number != "1.2.3" || got.Title != "Ensure test thing" {
		t.Fatalf("unexpected number/title: %#v", got)
	}
	if !got.RequireOne {
		t.Fatal("RequireOne = false, want true")
	}
	if len(got.Commands) != 2 {
		t.Fatalf("got %d commands, want 2", len(got.Commands))
	}
	if got.Commands[0].Cmd != "echo PASS" {
		t.Fatalf("first command was not trimmed: %q", got.Commands[0].Cmd)
	}
	if got.Commands[0].Expect != ".*PASS.*" || got.Commands[0].Invert || got.Commands[0].Description != "pass check" {
		t.Fatalf("unexpected first command: %#v", got.Commands[0])
	}
	if got.Commands[1].Cmd != "echo FAIL" || got.Commands[1].Expect != ".*FAIL.*" || !got.Commands[1].Invert {
		t.Fatalf("unexpected second command: %#v", got.Commands[1])
	}
}

func TestLoadKeepsRuleWithoutAuditCommands(t *testing.T) {
	path := writeAuditXML(t, auditItem(t, "1.2.3 Manual only rule", "remediate", false, ""))
	checks, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(checks) != 1 {
		t.Fatalf("got %d checks, want 1", len(checks))
	}
	if len(checks[0].Commands) != 0 {
		t.Fatalf("got %d commands, want 0", len(checks[0].Commands))
	}
}

func TestLoadReportsMalformedCommandXML(t *testing.T) {
	settings := `<ITEMS><ITEM><NAME>COMMANDEXECUTE</NAME><VALUE>` + escapeXML(t, `<commands><cmd></commands>`) + `</VALUE></ITEM></ITEMS>`
	path := writeAuditXML(t, auditItem(t, "1.2.3 Broken rule", "remediate", false, settings))

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load succeeded, want malformed COMMANDEXECUTE error")
	}
	if !strings.Contains(err.Error(), "decode COMMANDEXECUTE") {
		t.Fatalf("Load error = %v, want decode COMMANDEXECUTE", err)
	}
}

func TestShellQuote(t *testing.T) {
	tests := map[string]string{
		"":      "''",
		"abc":   "'abc'",
		"a b":   "'a b'",
		"a'b":   "'a'\\''b'",
		"'":     "''\\'''",
		"a'b'c": "'a'\\''b'\\''c'",
	}
	for input, want := range tests {
		if got := shellQuote(input); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestWriteScriptQuotesRulesAndCommands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.sh")
	ruleWithQuote := "1.2.3 Has 'quote'"
	manualRule := "1.2.4 Manual rule"
	checks := []Check{
		{
			Number:     "1.2.3",
			Title:      "Has 'quote'",
			RequireOne: true,
			Commands: []Command{{
				Cmd:    "echo 'PASS'",
				Expect: ".*PASS.*",
				Invert: true,
			}},
		},
		{Number: "1.2.4", Title: "Manual rule"},
	}

	if err := WriteScript(path, checks); err != nil {
		t.Fatalf("WriteScript: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	for _, want := range []string{
		"check " + shellQuote(ruleWithQuote) + " true",
		shellQuote(".*PASS.*") + " true " + shellQuote("echo 'PASS'"),
		"noaudit+=(" + shellQuote(manualRule) + ")",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("generated script does not contain %q\nscript:\n%s", want, script)
		}
	}
}
