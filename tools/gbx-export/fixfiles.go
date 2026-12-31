package main

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

// checkFixFiles keeps the site's fix diffs complete: every file that differs
// between the two trees must hold a marker of some case or be listed in a
// case's fix_files, and every fix_files entry must differ between the trees.
// Without it, a fix outside the case's locations (VA-SSRF-02's guarded client
// in v0.1.2) silently drops out of the case's fix diff.
//
// A difference that belongs to no case is listed in beyondCases (export.yaml)
// instead, and no fix diff shows it. Such a file must differ between the
// trees and must not belong to a case.
func checkFixFiles(r *result, beyondCases []string) []string {
	vuln, sec := r.trees[gt.Vulnerable], r.trees[gt.Secure]
	differs := func(name string) bool {
		a, okA := vuln.files[name]
		b, okB := sec.files[name]
		if !okA || !okB {
			return okA || okB
		}
		return !bytes.Equal(a.data, b.data)
	}
	covered := map[string]bool{}
	for _, t := range []*tree{vuln, sec} {
		for _, loc := range t.markers {
			covered[loc.File] = true
		}
	}
	var problems []string
	for _, cd := range r.cases {
		for _, f := range cd.c.FixFiles {
			covered[f] = true
			if !differs(f) {
				problems = append(problems, fmt.Sprintf("%s: fix_files %q does not differ between the trees", cd.c.ID, f))
			}
		}
	}
	for _, f := range beyondCases {
		if covered[f] {
			problems = append(problems, fmt.Sprintf("beyondCases: %q belongs to a case", f))
		}
		if !differs(f) {
			problems = append(problems, fmt.Sprintf("beyondCases: %q does not differ between the trees", f))
		}
	}
	for _, f := range beyondCases {
		covered[f] = true
	}
	names := map[string]bool{}
	for _, t := range []*tree{vuln, sec} {
		for n := range t.files {
			names[n] = true
		}
	}
	var missing []string
	for n := range names {
		if differs(n) && !covered[n] {
			missing = append(missing, n)
		}
	}
	sort.Strings(missing)
	for _, n := range missing {
		problems = append(problems, fmt.Sprintf("%s differs between the trees but holds no case location and is in no case's fix_files or in beyondCases", n))
	}
	return problems
}
