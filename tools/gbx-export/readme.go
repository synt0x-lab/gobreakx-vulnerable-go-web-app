package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

// Required README sections, in this order. The site renders every case page
// from them, so every case must have the same structure. A case may end
// with an optional "Notes" section.
var (
	realSections = []string{"Summary", "Impact", "Where", "Exploitation", "Fix"}
	trapSections = []string{"Summary", "Why it is safe", "Where", "Verification"}
	optionalLast = "Notes"
)

var h2RE = regexp.MustCompile(`^## (.+?)\s*$`)

// checkReadme enforces the case README structure: the title line
// "# <id>: <title>" from case.yaml, then the required sections in order,
// each with content. Hints belong in case.yaml, not in the README.
func checkReadme(c *gt.Case, md []byte) error {
	lines := strings.Split(strings.ReplaceAll(string(md), "\r\n", "\n"), "\n")
	if want := "# " + c.ID + ": " + c.Title; len(lines) == 0 || lines[0] != want {
		return fmt.Errorf("%s/README.md: first line must be %q", c.ID, want)
	}
	var got []string
	content := map[string]bool{}
	inFence := false
	current := ""
	for _, l := range lines[1:] {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			inFence = !inFence
		}
		if !inFence {
			if strings.HasPrefix(l, "# ") {
				return fmt.Errorf("%s/README.md: only one level-1 heading (the title) is allowed", c.ID)
			}
			if m := h2RE.FindStringSubmatch(l); m != nil {
				current = m[1]
				got = append(got, current)
				continue
			}
		}
		if current != "" && strings.TrimSpace(l) != "" {
			content[current] = true
		}
	}
	want := realSections
	if c.Trap {
		want = trapSections
	}
	if len(got) > 0 && got[len(got)-1] == optionalLast && !slices.Contains(want, optionalLast) {
		got = got[:len(got)-1]
	}
	if !slices.Equal(got, want) {
		return fmt.Errorf("%s/README.md: sections are %q, want %q (optionally followed by %q); hints go into case.yaml", c.ID, got, want, optionalLast)
	}
	for _, s := range want {
		if !content[s] {
			return fmt.Errorf("%s/README.md: section %q is empty", c.ID, s)
		}
	}
	return nil
}
