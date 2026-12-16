package main

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// leakRE matches anything that would tell a scanner where a case is
// Matching is case-insensitive.
var leakRE = regexp.MustCompile(`(?i)gbx:|gbx\{|\bVA-[A-Z]+-[0-9]+|CWE-|vuln|insecure|exploit|unsafe`)

// goUnsafeRE matches a real use of Go's unsafe package: its import or a
// qualified identifier.
var goUnsafeRE = regexp.MustCompile(`^\s*(import\s+)?"unsafe"\s*$|\bunsafe\.(Pointer|Sizeof|Alignof|Offsetof|Add|Slice|SliceData|String|StringData)\b`)

// thirdPartyAPIRE matches reviewed identifiers of third-party APIs that
// contain a forbidden word. A case may need them, because the weakness is
// exactly the use of that API; any other occurrence of the word still fails
// the check. Extend this list only with a real, qualified API identifier.
var thirdPartyAPIRE = regexp.MustCompile(`\bhtml\.WithUnsafe\(\)|\bInsecureSkipVerify:`)

// leakAllowedFiles are exported files whose content is not checked: the
// licence texts.
var leakAllowedFiles = map[string]bool{"LICENSE": true, "NOTICE": true}

// checkLeaks reports every telling string in the names and contents of an
// exported tree. modulePath is allow-listed: it tells a
// scanner at most that this is a test application, not what or where.
func checkLeaks(t *tree, modulePath string) []string {
	var problems []string
	names := make([]string, 0, len(t.files))
	for n := range t.files {
		names = append(names, n)
	}
	sort.Strings(names)
	seenDirs := map[string]bool{}
	for _, name := range names {
		for dir := path.Dir(name); dir != "." && !seenDirs[dir]; dir = path.Dir(dir) {
			seenDirs[dir] = true
			if leakRE.MatchString(path.Base(dir)) {
				problems = append(problems, fmt.Sprintf("%s: directory name %q", t.variant, dir))
			}
		}
		if leakRE.MatchString(path.Base(name)) {
			problems = append(problems, fmt.Sprintf("%s: file name %q", t.variant, name))
		}
		if leakAllowedFiles[name] {
			continue
		}
		isGo := strings.HasSuffix(name, ".go")
		for i, line := range strings.Split(string(t.files[name].data), "\n") {
			check := strings.ReplaceAll(line, modulePath, "")
			if isGo {
				check = goUnsafeRE.ReplaceAllString(check, "")
				check = thirdPartyAPIRE.ReplaceAllString(check, "")
			}
			if m := leakRE.FindString(check); m != "" {
				problems = append(problems, fmt.Sprintf("%s: %s:%d: %q in %q", t.variant, name, i+1, m, strings.TrimSpace(line)))
			}
		}
	}
	return problems
}
