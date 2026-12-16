package harness

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// repoRoot returns the author repository's root directory.
func repoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// GoMod returns the go.mod of the exported tree for the build under test:
// the vulnerable tree's comes from the SCA cases' delivery files.
func GoMod(t *testing.T) string {
	t.Helper()
	name := filepath.Join(repoRoot(), "go.mod")
	if !Secure {
		name = filepath.Join(repoRoot(), "cases", "VA-DEP-01", "files", "go.vuln.mod")
	}
	data, err := os.ReadFile(name) //nolint:gosec // G304: fixed paths in the repository
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// ModuleVersion returns the version of a required module in GoMod.
func ModuleVersion(t *testing.T, module string) string {
	t.Helper()
	for line := range strings.Lines(GoMod(t)) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == module {
			return f[1]
		}
		if len(f) >= 3 && f[0] == "require" && f[1] == module {
			return f[2]
		}
	}
	t.Fatalf("%s is not required in go.mod", module)
	return ""
}

// VersionLess compares two release versions vMAJOR.MINOR.PATCH.
func VersionLess(a, b string) bool {
	pa, pb := parts(a), parts(b)
	for i := range 3 {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

func parts(v string) [3]int {
	var out [3]int
	core, _, _ := strings.Cut(strings.TrimPrefix(v, "v"), "-")
	for i, s := range strings.SplitN(core, ".", 3) {
		out[i], _ = strconv.Atoi(s)
	}
	return out
}

// Imports reports whether the server program of the build under test
// links pkg (go list -deps).
func Imports(t *testing.T, pkg string) bool {
	t.Helper()
	tags := ""
	if Secure {
		tags = "secure"
	}
	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-tags", tags, "./cmd/gobreakx") //nolint:gosec // G204: fixed arguments
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for line := range strings.Lines(string(out)) {
		if strings.TrimSpace(line) == pkg {
			return true
		}
	}
	return false
}

// DeliveryFile returns a case's delivery file (files/ in the case
// directory, the test's working directory) for the build under test: name
// is the exported path, e.g. deploy/production/Dockerfile or
// .github/workflows/ci.yml.
func DeliveryFile(t *testing.T, name string) string {
	t.Helper()
	variant := "vuln"
	if Secure {
		variant = "secure"
	}
	dir, base := filepath.Split(filepath.FromSlash(name))
	ext := filepath.Ext(base)
	data, err := os.ReadFile(filepath.Join("files", dir, strings.TrimSuffix(base, ext)+"."+variant+ext)) //nolint:gosec // G304: a case file named by the test
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
