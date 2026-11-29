package audit

import (
	"encoding/xml"
	"fmt"
	"os"
	"strings"
)

// Command is one <cmd> of COMMANDEXECUTE: run Cmd, the check passes when the
// output matches Expect (inverted when Invert is true).
type Command struct {
	Cmd         string
	Expect      string
	Invert      bool
	Description string
}

// Check is the audit of one benchmark rule.
type Check struct {
	Number     string
	Title      string
	RequireOne bool // COMMANDEXECUTEREQUIREONE: one passing command is enough
	Commands   []Command
}

type xmlList struct {
	Items []xmlItem `xml:"ITEM"`
}

type xmlItem struct {
	Name     string `xml:"NAME"`
	Disabled bool   `xml:"DISABLED"`
	Solution string `xml:"SOLUTION"`
	Settings string `xml:"SETTINGS"` // escaped XML: <ITEMS><ITEM><NAME/><VALUE/></ITEM>...</ITEMS>
}

type xmlSettings struct {
	Items []struct {
		Name  string `xml:"NAME"`
		Value string `xml:"VALUE"`
	} `xml:"ITEM"`
}

type xmlCommands struct { // VALUE of COMMANDEXECUTE, escaped once more: <commands><cmd>...</cmd></commands>
	Cmds []struct {
		Name        string `xml:"NAME"`
		Expect      string `xml:"EXPECT"`
		Invert      bool   `xml:"INVERT"`
		Description string `xml:"DESCRIPTION"`
	} `xml:"cmd"`
}

// Load returns one Check per enabled rule that has a SOLUTION, in file order.
// Rules without COMMANDEXECUTE get a Check with no Commands.
func Load(path string) ([]Check, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list xmlList
	if err := xml.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}

	var checks []Check
	for _, it := range list.Items {
		if it.Disabled || strings.TrimSpace(it.Solution) == "" {
			continue
		}
		number, title, _ := strings.Cut(strings.TrimSpace(it.Name), " ")
		c := Check{Number: number, Title: strings.TrimSpace(title)}

		if strings.TrimSpace(it.Settings) != "" {
			var s xmlSettings
			if err := xml.Unmarshal([]byte(it.Settings), &s); err != nil {
				return nil, fmt.Errorf("rule %s: decode SETTINGS: %w", number, err)
			}
			for _, kv := range s.Items {
				switch kv.Name {
				case "COMMANDEXECUTEREQUIREONE":
					c.RequireOne = strings.TrimSpace(kv.Value) == "true"
				case "COMMANDEXECUTE":
					if strings.TrimSpace(kv.Value) == "" {
						continue
					}
					var cmds xmlCommands
					if err := xml.Unmarshal([]byte(kv.Value), &cmds); err != nil {
						return nil, fmt.Errorf("rule %s: decode COMMANDEXECUTE: %w", number, err)
					}
					for _, x := range cmds.Cmds {
						c.Commands = append(c.Commands, Command{
							Cmd:         strings.TrimSpace(x.Name),
							Expect:      x.Expect,
							Invert:      x.Invert,
							Description: x.Description,
						})
					}
				}
			}
		}
		checks = append(checks, c)
	}
	return checks, nil
}

const header = `#!/usr/bin/env bash
# Generated from the benchmark COMMANDEXECUTE checks: prints PASS/FAIL per rule.
# Exit 0 when every rule passes, 1 otherwise. Command output goes to $LOG.

if [ "$(id -u)" -ne 0 ]; then echo "must run as root" >&2; exit 1; fi

LOG="${LOG:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/audit.log}"
: > "$LOG"
pass=0
failed=()
noaudit=()

# run_cmd <expect> <invert> <cmd>: returns 0 when the command passes.
run_cmd() {
	local out m
	out="$(bash -c "$3" 2>&1)"
	printf '%s\n' "$out" >> "$LOG"
	if grep -Eq -- "$1" <<< "$out"; then m=0; else m=1; fi
	[ "$2" = true ] && m=$((1 - m))
	return $m
}

# check <rule> <require_one> <expect> <invert> <cmd> [<expect> <invert> <cmd>]...
check() {
	local rule=$1 one=$2 ok=0 bad=0
	shift 2
	echo "===== $rule =====" >> "$LOG"
	while [ $# -ge 3 ]; do
		if run_cmd "$1" "$2" "$3"; then ok=$((ok + 1)); else bad=$((bad + 1)); fi
		shift 3
	done
	if { [ "$one" = true ] && [ $ok -gt 0 ]; } || { [ "$one" != true ] && [ $bad -eq 0 ]; }; then
		pass=$((pass + 1))
		echo "PASS $rule"
	else
		failed+=("$rule")
		echo "FAIL $rule"
	fi
}

`

const footer = `
echo "done: $pass pass, ${#failed[@]} fail, ${#noaudit[@]} without audit"
if [ ${#noaudit[@]} -gt 0 ]; then
	echo "NO AUDIT:"
	printf '  %s\n' "${noaudit[@]}"
fi
if [ ${#failed[@]} -gt 0 ]; then
	echo "FAILED rules:"
	printf '  %s\n' "${failed[@]}"
	exit 1
fi
`

// WriteScript writes a single bash script that runs every check.
func WriteScript(path string, checks []Check) error {
	var b strings.Builder
	b.WriteString(header)
	for _, c := range checks {
		rule := c.Number + " " + c.Title
		if len(c.Commands) == 0 {
			fmt.Fprintf(&b, "noaudit+=(%s)\n", shellQuote(rule))
			continue
		}
		fmt.Fprintf(&b, "check %s %t", shellQuote(rule), c.RequireOne)
		for _, cmd := range c.Commands {
			fmt.Fprintf(&b, " \\\n\t%s %t %s", shellQuote(cmd.Expect), cmd.Invert, shellQuote(cmd.Cmd))
		}
		b.WriteString("\n")
	}
	b.WriteString(footer)
	return os.WriteFile(path, []byte(b.String()), 0o755)
}

// shellQuote wraps s in single quotes so bash passes it through unchanged.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
