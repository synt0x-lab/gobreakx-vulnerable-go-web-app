package gt

import (
	"strings"
	"testing"
)

// TestFixFiles checks fix_files: clean relative paths of the exported tree,
// listed once, and none on a trap.
func TestFixFiles(t *testing.T) {
	for _, tc := range []struct {
		name  string
		trap  bool
		files []string
		bad   string
	}{
		{"clean paths", false, []string{"internal/webhooks/client.go", "go.sum"}, ""},
		{"absolute", false, []string{"/etc/passwd"}, `fix_files "/etc/passwd"`},
		{"parent", false, []string{"../x.go"}, `fix_files "../x.go"`},
		{"unclean", false, []string{"internal/./x.go"}, `fix_files "internal/./x.go"`},
		{"empty", false, []string{""}, `fix_files ""`},
		{"twice", false, []string{"go.sum", "go.sum"}, `fix_files "go.sum" is listed twice`},
		{"trap", true, []string{"go.sum"}, "a trap has no fix_files"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Case{Trap: tc.trap, FixFiles: tc.files}
			msg := ""
			if err := c.Validate(); err != nil {
				msg = err.Error()
			}
			fixErr := strings.Contains(msg, "fix_files")
			if tc.bad == "" && fixErr {
				t.Fatalf("unexpected fix_files error: %v", msg)
			}
			if tc.bad != "" && !strings.Contains(msg, tc.bad) {
				t.Fatalf("want an error with %q, got: %v", tc.bad, msg)
			}
		})
	}
}
