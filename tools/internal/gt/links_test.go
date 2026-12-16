package gt

import (
	"strings"
	"testing"
)

// TestLinkIDs checks the spelling of link IDs: checklist items as the site
// writes them (JWT-07), concepts and articles as lowercase slugs.
func TestLinkIDs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		links Links
		bad   string
	}{
		{"site spelling", Links{Checks: []string{"JWT-07", "OAUTH-41"}, Concepts: []string{"sql-injection"}}, ""},
		{"lowercase check", Links{Checks: []string{"jwt-07"}}, `check link "jwt-07"`},
		{"check without number", Links{Checks: []string{"JWT"}}, `check link "JWT"`},
		{"uppercase concept", Links{Concepts: []string{"JWT"}}, `link "JWT" is not a lowercase slug`},
		{"article with space", Links{Articles: []string{"a b"}}, `link "a b" is not a lowercase slug`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Case{Links: tc.links}
			err := c.Validate()
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			linkErr := strings.Contains(msg, "link ")
			if tc.bad == "" && linkErr {
				t.Fatalf("unexpected link error: %v", msg)
			}
			if tc.bad != "" && !strings.Contains(msg, tc.bad) {
				t.Fatalf("want an error with %q, got: %v", tc.bad, msg)
			}
		})
	}
}
