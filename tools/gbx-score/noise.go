package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

// noiseEntry is one reviewed group of unclassified findings
// (known-noise.yaml, MATCH-POLICY.md rule 4): findings of a tool's rule
// that hit no case and are not a weakness, or not one worth a case.
type noiseEntry struct {
	ID     string `yaml:"id"`
	Tool   string `yaml:"tool"`
	Rule   string `yaml:"rule"`  // exact, "prefix*" or "*suffix"
	Where  string `yaml:"where"` // optional prefix of the file or request path
	Reason string `yaml:"reason"`
}

func loadNoise(p string) ([]noiseEntry, error) {
	if p == "" {
		return nil, nil
	}
	data, err := os.ReadFile(p) //nolint:gosec // G304: command-line path
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var entries []noiseEntry
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.ID == "" || e.Tool == "" || e.Rule == "" || strings.TrimSpace(e.Reason) == "" {
			return nil, fmt.Errorf("%s: entry %q needs id, tool, rule and reason", p, e.ID)
		}
		if seen[e.ID] {
			return nil, fmt.Errorf("%s: duplicate id %q", p, e.ID)
		}
		seen[e.ID] = true
	}
	return entries, nil
}

// markNoise sets KnownNoise on the unclassified findings a reviewed entry
// covers.
func markNoise(res *ToolResult, entries []noiseEntry) {
	for i := range res.Unclassified {
		u := &res.Unclassified[i]
		where := u.File
		if where == "" {
			where = u.URL
		}
		for _, e := range entries {
			if e.Tool != res.Name {
				continue
			}
			if !ruleMatches(e.Rule, u.Rule) {
				continue
			}
			if e.Where != "" && !strings.HasPrefix(where, e.Where) {
				continue
			}
			u.KnownNoise = e.ID
			break
		}
	}
}

// ruleMatches matches a rule ID against an exact ID, "prefix*" or
// "*suffix" (rule IDs of Semgrep-style tools begin with the rule pack's
// path).
func ruleMatches(pattern, rule string) bool {
	if p, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(rule, p)
	}
	if p, ok := strings.CutPrefix(pattern, "*"); ok {
		return strings.HasSuffix(rule, p)
	}
	return pattern == rule
}
