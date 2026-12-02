package benchmark

import (
	"encoding/xml"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Rule is one benchmark ITEM that carries a remediation (SOLUTION).
type Rule struct {
	Order    int
	XID      string
	Parent   string
	Number   string
	Title    string
	Name     string
	Level    string
	Solution string
}

var ruleNumberRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

type itemList struct {
	Items []item `xml:"ITEM"`
}

type item struct {
	XID      string `xml:"XID"`
	Parent   string `xml:"PARENT"`
	Name     string `xml:"NAME"`
	Level    string `xml:"LEVEL"`
	Solution string `xml:"SOLUTION"`
	Disabled bool   `xml:"DISABLED"`
}

// Load parses the benchmark XML and returns the rules that have a SOLUTION,
// in file order.
func Load(path string) ([]Rule, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open benchmark %s: %w", path, err)
	}
	defer f.Close()

	var list itemList
	if err := xml.NewDecoder(f).Decode(&list); err != nil {
		return nil, fmt.Errorf("decode benchmark %s: %w", path, err)
	}

	rules := make([]Rule, 0, len(list.Items))
	for i, it := range list.Items {
		if it.Disabled || strings.TrimSpace(it.Solution) == "" {
			continue
		}
		name := strings.TrimSpace(it.Name)
		number, title, _ := strings.Cut(name, " ")
		if !ruleNumberRe.MatchString(number) {
			return nil, fmt.Errorf("rule %q has invalid number %q", name, number)
		}
		rules = append(rules, Rule{
			Order:    i,
			XID:      strings.TrimSpace(it.XID),
			Parent:   strings.TrimSpace(it.Parent),
			Number:   number,
			Title:    strings.TrimSpace(title),
			Name:     name,
			Level:    strings.TrimSpace(it.Level),
			Solution: it.Solution,
		})
	}
	return rules, nil
}
