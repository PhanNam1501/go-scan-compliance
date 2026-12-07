// Package decide resolves which benchmark rules should run, which are skipped
// because a conflicting alternative was chosen, and which need a human.
// The logic is deterministic: every decision traces back to the benchmark
// tree, conflicts.yml, policy.yml or the facts probe.
package decide

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"

	"go-scan-compliance/internal/benchmark"
)

// Branch is one alternative inside a conflict group: a benchmark section id
// plus the implementation name it represents (used to match fact values).
type Branch struct {
	ID    string `yaml:"id"`
	Label string `yaml:"label"`
}

// ConflictGroup is a set of mutually exclusive benchmark branches, e.g.
// "4.1 Configure UncomplicatedFirewall" vs "4.2 Configure nftables".
type ConflictGroup struct {
	Name     string   `yaml:"name"`
	Branches []Branch `yaml:"branches"`
	// Fact is the fact key carrying the active implementation on the server
	// (e.g. firewall.active_backend). Empty means facts never decide this group.
	Fact string `yaml:"fact"`
	// Default is the fallback branch label when neither facts nor policy decide.
	Default string `yaml:"default"`
}

// Conflicts is the parsed conflicts.yml.
type Conflicts struct {
	Groups []ConflictGroup `yaml:"conflict_groups"`
}

// Policy is the parsed policy.yml: site/business choices overriding the
// conflict group defaults.
type Policy struct {
	BranchPreferences map[string]string `yaml:"branch_preferences"`
	// ManualSections are benchmark section ids whose rules are forced to
	// MANUAL regardless of their generated scripts, e.g. sshd (5.1) where a
	// mistake locks every ssh session out of the server. Humans fix those
	// by hand instead.
	ManualSections []string `yaml:"manual_sections"`
}

// Facts is a flat fact key -> value map as produced by a probe. Phase 1
// treats it as optional input; a missing key simply never matches.
type Facts map[string]string

// Status of one rule in the plan.
type Status string

const (
	Auto   Status = "AUTO"
	Manual Status = "MANUAL"
	Skip   Status = "SKIP"
)

// Decision is the verdict for one benchmark rule, with the reason it was made.
type Decision struct {
	Number string `json:"number"`
	Title  string `json:"title"`
	Status Status `json:"status"`
	Branch string `json:"branch,omitempty"` // conflict group branch the rule belongs to, if any
	Group  string `json:"group,omitempty"`
	Reason string `json:"reason"`
}

// LoadConflicts parses conflicts.yml. An empty path yields empty conflicts,
// which is valid: no group, no skipping.
func LoadConflicts(path string) (*Conflicts, error) {
	c := &Conflicts{}
	if path == "" {
		return c, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read conflicts %s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("parse conflicts %s: %w", path, err)
	}
	for _, g := range c.Groups {
		if g.Name == "" {
			return nil, fmt.Errorf("conflicts %s: group without a name", path)
		}
		if len(g.Branches) < 2 {
			return nil, fmt.Errorf("conflicts %s: group %q needs at least 2 branches", path, g.Name)
		}
		seen := map[string]bool{}
		for _, b := range g.Branches {
			if b.ID == "" || b.Label == "" {
				return nil, fmt.Errorf("conflicts %s: group %q has a branch without id or label", path, g.Name)
			}
			if seen[b.Label] {
				return nil, fmt.Errorf("conflicts %s: group %q repeats branch label %q", path, g.Name, b.Label)
			}
			seen[b.Label] = true
		}
	}
	return c, nil
}

// LoadPolicy parses policy.yml. An empty path yields an empty policy.
func LoadPolicy(path string) (*Policy, error) {
	p := &Policy{BranchPreferences: map[string]string{}}
	if path == "" {
		return p, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy %s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, p); err != nil {
		return nil, fmt.Errorf("parse policy %s: %w", path, err)
	}
	return p, nil
}

// MergeConflicts layers override on top of base: groups present in both are
// taken from override entirely, groups unique to either side are kept.
// It is how benchmarks/common/conflicts.yml combines with the per-benchmark file.
func MergeConflicts(base, override *Conflicts) *Conflicts {
	merged := &Conflicts{}
	index := map[string]int{}
	for _, g := range base.Groups {
		index[g.Name] = len(merged.Groups)
		merged.Groups = append(merged.Groups, g)
	}
	for _, g := range override.Groups {
		if i, ok := index[g.Name]; ok {
			merged.Groups[i] = g
		} else {
			merged.Groups = append(merged.Groups, g)
		}
	}
	return merged
}

// MergePolicy layers override on top of base per branch preference key.
func MergePolicy(base, override *Policy) *Policy {
	merged := &Policy{BranchPreferences: map[string]string{}, ManualSections: append([]string{}, base.ManualSections...)}
	for k, v := range base.BranchPreferences {
		merged.BranchPreferences[k] = v
	}
	for k, v := range override.BranchPreferences {
		merged.BranchPreferences[k] = v
	}
	seen := map[string]bool{}
	for _, sec := range merged.ManualSections {
		seen[sec] = true
	}
	for _, sec := range override.ManualSections {
		if !seen[sec] {
			merged.ManualSections = append(merged.ManualSections, sec)
		}
	}
	return merged
}

// groupChoice is the resolved winner of one conflict group.
type groupChoice struct {
	branch   Branch
	resolved bool   // false when facts report a live conflict no source may resolve
	why      string // human-readable reason for the choice
}

// resolve picks the winning branch of one group: facts first (a running
// implementation must not be overridden), then the site policy, then the
// group default. A fact value of "conflict" means several implementations
// are active at once, which only a human may untangle.
func resolve(g ConflictGroup, policy *Policy, facts Facts) (groupChoice, error) {
	branchByLabel := func(label string) (Branch, bool) {
		for _, b := range g.Branches {
			if b.Label == label {
				return b, true
			}
		}
		return Branch{}, false
	}

	if g.Fact != "" {
		if value, ok := facts[g.Fact]; ok && value != "" {
			if value == "conflict" {
				return groupChoice{resolved: false, why: fmt.Sprintf(
					"fact %s reports several active implementations; a human must pick one", g.Fact)}, nil
			}
			if b, ok := branchByLabel(value); ok {
				return groupChoice{branch: b, resolved: true, why: fmt.Sprintf(
					"server already runs %s (fact %s)", value, g.Fact)}, nil
			}
			// Unknown fact values (e.g. "none") fall through to policy/default.
		}
	}

	if label := policy.BranchPreferences[g.Name]; label != "" {
		b, ok := branchByLabel(label)
		if !ok {
			return groupChoice{}, fmt.Errorf("policy prefers %q for group %q, which is not one of its branches", label, g.Name)
		}
		return groupChoice{branch: b, resolved: true, why: "policy preference"}, nil
	}

	if g.Default != "" {
		b, ok := branchByLabel(g.Default)
		if !ok {
			return groupChoice{}, fmt.Errorf("group %q default %q is not one of its branches", g.Name, g.Default)
		}
		return groupChoice{branch: b, resolved: true, why: fmt.Sprintf("no conflicting implementation detected, default %s", g.Default)}, nil
	}

	return groupChoice{resolved: false, why: "no facts, no policy preference and no default: cannot resolve"}, nil
}

// membership describes how one rule sits inside one conflict group.
type membership struct {
	group  ConflictGroup
	branch Branch
}

// Decide assigns each rule a status. scriptStatus reports the STATUS line of
// the generated script for a rule number ("", "AUTO" or "MANUAL"); rules are
// matched to conflict branches through the benchmark tree.
func Decide(rules []benchmark.Rule, tree *benchmark.Tree, conflicts *Conflicts, policy *Policy, facts Facts, scriptStatus func(number string) string) ([]Decision, error) {
	// Resolve every group once so all member rules share one consistent choice.
	choices := make([]groupChoice, len(conflicts.Groups))
	for i, g := range conflicts.Groups {
		choice, err := resolve(g, policy, facts)
		if err != nil {
			return nil, err
		}
		choices[i] = choice
	}

	decisions := make([]Decision, 0, len(rules))
	for _, rule := range rules {
		d := Decision{Number: rule.Number, Title: rule.Title}

		// Sections the policy pins to MANUAL win over everything else: no
		// script, however well generated, may automate them.
		forced := ""
		for _, sec := range policy.ManualSections {
			if tree.Under(rule.XID, sec) {
				forced = sec
				break
			}
		}
		if forced != "" {
			d.Status = Manual
			d.Reason = fmt.Sprintf("section %s is pinned to MANUAL by policy", forced)
			decisions = append(decisions, d)
			continue
		}

		// Which conflict group branch, if any, does this rule sit under?
		var member *membership
		var choice *groupChoice
		for i, g := range conflicts.Groups {
			for _, b := range g.Branches {
				if tree.Under(rule.XID, b.ID) {
					member = &membership{group: g, branch: b}
					choice = &choices[i]
					break
				}
			}
			if member != nil {
				break
			}
		}

		switch {
		case member != nil && !choice.resolved:
			d.Status = Manual
			d.Group = member.group.Name
			d.Branch = member.branch.ID
			d.Reason = fmt.Sprintf("conflict group %s unresolved: %s", member.group.Name, choice.why)
		case member != nil && member.branch.ID != choice.branch.ID:
			d.Status = Skip
			d.Group = member.group.Name
			d.Branch = member.branch.ID
			d.Reason = fmt.Sprintf("conflict group %s: chose %s (branch %s) — %s",
				member.group.Name, choice.branch.Label, choice.branch.ID, choice.why)
		default:
			status := scriptStatus(rule.Number)
			d.Status = Auto
			d.Reason = "script is AUTO"
			switch status {
			case "MANUAL":
				d.Status = Manual
				d.Reason = "script is MANUAL (needs a site-specific decision)"
			case "":
				d.Status = Manual
				d.Reason = "no generated script found"
			}
			if member != nil {
				d.Group = member.group.Name
				d.Branch = member.branch.ID
				d.Reason = fmt.Sprintf("conflict group %s: chose %s — %s; %s",
					member.group.Name, choice.branch.Label, choice.why, d.Reason)
			}
		}
		decisions = append(decisions, d)
	}
	return decisions, nil
}

// ByStatus groups decisions by status for the report, keeping rule order.
func ByStatus(decisions []Decision) map[Status][]Decision {
	grouped := map[Status][]Decision{Auto: {}, Manual: {}, Skip: {}}
	for _, d := range decisions {
		grouped[d.Status] = append(grouped[d.Status], d)
	}
	return grouped
}

// StatusOrder is the display order of statuses in reports.
var StatusOrder = []Status{Auto, Manual, Skip}
