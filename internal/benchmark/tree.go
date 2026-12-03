package benchmark

import (
	"encoding/xml"
	"fmt"
	"os"
	"strings"
)

// Node is one ITEM in the benchmark, whether it is a section header
// (no SOLUTION) or a leaf rule. The tree structure is encoded in the XML
// through PARENT pointing at the XID of the parent item; -1 means root level.
type Node struct {
	XID     string
	Parent  string
	Number  string // dotted number parsed from NAME, empty when NAME has none
	Title   string
	HasRule bool // true when the item carries a SOLUTION, i.e. it is a leaf rule
}

// Tree is the benchmark item hierarchy as a XID lookup table. Only upward
// walks (rule -> parent -> grandparent) are needed, so there are no child links.
type Tree struct {
	nodes map[string]*Node
}

type treeItem struct {
	XID      string `xml:"XID"`
	Parent   string `xml:"PARENT"`
	Name     string `xml:"NAME"`
	Solution string `xml:"SOLUTION"`
	Disabled bool   `xml:"DISABLED"`
}

type treeItemList struct {
	Items []treeItem `xml:"ITEM"`
}

// LoadTree parses every ITEM of the benchmark (including section headers)
// and builds the parent hierarchy. Unlike Load, it does not skip items
// without a SOLUTION; disabled items are included as well because sections
// may still be referenced as parents.
func LoadTree(path string) (*Tree, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open benchmark %s: %w", path, err)
	}
	defer f.Close()

	var list treeItemList
	if err := xml.NewDecoder(f).Decode(&list); err != nil {
		return nil, fmt.Errorf("decode benchmark %s: %w", path, err)
	}

	t := &Tree{nodes: make(map[string]*Node, len(list.Items))}
	for _, it := range list.Items {
		name := strings.TrimSpace(it.Name)
		number, title, _ := strings.Cut(name, " ")
		if !ruleNumberRe.MatchString(number) {
			number = ""
			title = name
		}
		xid := strings.TrimSpace(it.XID)
		if xid == "" {
			continue // no identity, cannot be linked into the tree
		}
		t.nodes[xid] = &Node{
			XID:     xid,
			Parent:  strings.TrimSpace(it.Parent),
			Number:  number,
			Title:   strings.TrimSpace(title),
			HasRule: strings.TrimSpace(it.Solution) != "" && !it.Disabled,
		}
	}
	return t, nil
}

const maxAncestorDepth = 20

// Ancestors walks from the node xid up to the root and returns the numbers
// of its ancestors, outermost first: for rule 4.1.1 under 4.1 under 4 it
// returns ["4", "4.1"]. Ancestors without a dotted number (e.g. unnumbered
// headers) are skipped. It returns an error on a parent cycle.
func (t *Tree) Ancestors(xid string) ([]string, error) {
	node, ok := t.nodes[xid]
	if !ok {
		return nil, fmt.Errorf("unknown xid %q", xid)
	}

	chain := []string{}
	visited := map[string]bool{xid: true}
	cur := node.Parent
	for cur != "" && cur != "-1" {
		if visited[cur] {
			return nil, fmt.Errorf("parent cycle at xid %q", cur)
		}
		visited[cur] = true
		parent, ok := t.nodes[cur]
		if !ok {
			break // dangling parent reference: treat the chain as ending here
		}
		if parent.Number != "" {
			chain = append([]string{parent.Number}, chain...)
		}
		if len(chain) >= maxAncestorDepth {
			return nil, fmt.Errorf("ancestor chain deeper than %d at xid %q", maxAncestorDepth, xid)
		}
		cur = parent.Parent
	}
	return chain, nil
}

// Under reports whether the rule identified by xid sits under the given
// section number: either one of its ancestors has exactly that number, or
// the rule's own number is the section number or starts with sectionNumber
// followed by a dot (covers benchmarks where the direct parent is unnumbered).
func (t *Tree) Under(xid, sectionNumber string) bool {
	node, ok := t.nodes[xid]
	if !ok {
		return false
	}
	if node.Number == sectionNumber || strings.HasPrefix(node.Number, sectionNumber+".") {
		return true
	}
	ancestors, err := t.Ancestors(xid)
	if err != nil {
		return false
	}
	for _, number := range ancestors {
		if number == sectionNumber {
			return true
		}
	}
	return false
}
