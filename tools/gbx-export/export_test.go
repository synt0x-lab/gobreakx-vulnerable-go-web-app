package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

const fixture = "testdata/author"

func TestExportFixture(t *testing.T) {
	r, err := export(fixture, "test")
	if err != nil {
		t.Fatal(err)
	}
	vuln, sec := r.trees[gt.Vulnerable], r.trees[gt.Secure]

	for _, tr := range []*tree{vuln, sec} {
		f, ok := tr.files["internal/shop/find.go"]
		if !ok {
			t.Fatalf("%s: variant file not renamed to find.go", tr.variant)
		}
		if bytes.Contains(f.data, []byte("go:build")) || bytes.Contains(f.data, []byte("gbx")) {
			t.Errorf("%s: build constraint or marker left in find.go:\n%s", tr.variant, f.data)
		}
		if _, ok := tr.files["internal/practice/flags.go"]; ok {
			t.Errorf("%s: practice file exported", tr.variant)
		}
		if _, ok := tr.files["README.md"]; !ok {
			t.Errorf("%s: neutral README missing", tr.variant)
		}
	}
	// A delivery file replaces the author go.mod in its variant only.
	if !bytes.Contains(vuln.files["go.mod"].data, []byte("older release")) {
		t.Errorf("vulnerable go.mod not replaced by the delivery file:\n%s", vuln.files["go.mod"].data)
	}
	if bytes.Contains(sec.files["go.mod"].data, []byte("older release")) {
		t.Errorf("secure go.mod replaced by the vulnerable delivery file")
	}
	if !bytes.HasPrefix(vuln.files["internal/shop/find.go"].data, []byte("package shop")) {
		t.Errorf("build constraint and blank line not removed:\n%s", vuln.files["internal/shop/find.go"].data)
	}

	// Every resolved location must point at the line the marker was on.
	want := map[string]map[string]string{
		gt.Vulnerable: {
			"VA-DEMO-01 source": "n := name",
			"VA-DEMO-01 sink":   `return fmt.Sprintf("SELECT * FROM t WHERE n = '%s'", n)`,
			"VA-DEMO-02 sink":   "return md5.Sum(b)",
		},
		gt.Secure: {
			"VA-DEMO-01 source": "n := name",
			"VA-DEMO-01 sink":   `return "SELECT * FROM t WHERE n = ?"`,
			"VA-DEMO-02 sink":   "return md5.Sum(b)",
		},
	}
	for v, marks := range want {
		for m, text := range marks {
			loc, ok := r.trees[v].markers[m]
			if !ok {
				t.Fatalf("%s: marker %q not resolved", v, m)
			}
			lines := strings.Split(string(r.trees[v].files[loc.File].data), "\n")
			if got := strings.TrimSpace(lines[loc.Line-1]); got != text {
				t.Errorf("%s: %q at %s:%d is %q, want %q", v, m, loc.File, loc.Line, got, text)
			}
		}
	}

	byID := map[string]gt.Entry{}
	for _, e := range r.gt.Cases {
		byID[e.ID] = e
	}
	if !byID["VA-DEMO-01"].Variants[gt.Vulnerable].Real || byID["VA-DEMO-01"].Variants[gt.Secure].Real {
		t.Error("a real case must be real only in the vulnerable tree")
	}
	if byID["VA-DEMO-02"].Variants[gt.Vulnerable].Real || byID["VA-DEMO-02"].Variants[gt.Secure].Real {
		t.Error("a trap is never real")
	}
	d := string(r.fixDiff(byID["VA-DEMO-01"], []string{"go.mod"}))
	if !strings.Contains(d, `-	return fmt.Sprintf("SELECT * FROM t WHERE n = '%s'", n)`) || !strings.Contains(d, `+	return "SELECT * FROM t WHERE n = ?"`) {
		t.Errorf("fix diff does not show the fix:\n%s", d)
	}
	if !strings.Contains(d, "--- a/go.mod") {
		t.Errorf("fix diff does not show the fix_files entry go.mod:\n%s", d)
	}
	if d := r.fixDiff(byID["VA-DEMO-02"], nil); len(d) != 0 {
		t.Errorf("trap fix diff should be empty, got:\n%s", d)
	}
}

// TestExportDeterministic exports twice and requires byte-identical
// release files.
func TestExportDeterministic(t *testing.T) {
	var outs [2]string
	for i := range outs {
		outs[i] = t.TempDir()
		if err := run(fixture, outs[i], "test", ""); err != nil {
			t.Fatal(err)
		}
	}
	files, err := filepath.Glob(filepath.Join(outs[0], "release", "*"))
	if err != nil || len(files) != 4 {
		t.Fatalf("want 4 release files, got %v (%v)", files, err)
	}
	for _, f := range files {
		a, _ := os.ReadFile(f) //nolint:gosec // G304: test fixture path
		b, err := os.ReadFile(filepath.Join(outs[1], "release", filepath.Base(f)))
		if err != nil || !bytes.Equal(a, b) {
			t.Errorf("%s differs between two exports", filepath.Base(f))
		}
	}
}

func TestLeakCheck(t *testing.T) {
	const mod = "example.com/demo-vulnerable-app"
	tr := &tree{variant: "x", files: map[string]*file{
		"ok.go":            {data: []byte("package a\n\nimport (\n\t\"unsafe\"\n\t\"" + mod + "/b\"\n)\n\nvar _ = unsafe.Sizeof(0)\n")},
		"comment.go":       {data: []byte("package a\n// keeps the injection exploitable\n")},
		"id.md":            {data: []byte("see /cases/va-sqli-01/\n")},
		"cwe.txt":          {data: []byte("CWE-89\n")},
		"vulnhelpers/x.go": {data: []byte("package vulnhelpers\n")},
		"LICENSE":          {data: []byte("vuln\n")},
		"md.go":            {data: []byte("package a\n\nvar r = html.WithUnsafe()\n")},
		"md2.go":           {data: []byte("package a\n\n// rendering is unsafe here\nvar r = html.WithUnsafe()\n")},
		"tls.go":           {data: []byte("package a\n\nvar c = tls.Config{InsecureSkipVerify: true}\n")},
		"tls2.go":          {data: []byte("package a\n\nvar insecureTLS = tls.Config{InsecureSkipVerify: true}\n")},
	}}
	got := strings.Join(checkLeaks(tr, mod), "\n")
	for _, want := range []string{"comment.go:2", "id.md:1", "cwe.txt:1", `directory name "vulnhelpers"`, "vulnhelpers/x.go:1", "md2.go:3", "tls2.go:3"} {
		if !strings.Contains(got, want) {
			t.Errorf("leak check missed %s; got:\n%s", want, got)
		}
	}
	for _, bad := range []string{"ok.go", "LICENSE", "md.go:", "tls.go:"} {
		if strings.Contains(got, bad) {
			t.Errorf("leak check flagged allowed %s; got:\n%s", bad, got)
		}
	}
}

func TestStripMarkersErrors(t *testing.T) {
	for name, src := range map[string]string{
		"malformed":   "x := 1 // gbx:VA-X-01\n",
		"duplicate":   "a // gbx:VA-X-01 sink\nb // gbx:VA-X-01 sink\n",
		"dangling":    "a\n// gbx:VA-X-01 sink\n",
		"unknownRole": "a // gbx:VA-X-01 middle\n",
	} {
		if _, _, err := stripMarkers(name, []byte(src)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestApplyConstraintMismatch(t *testing.T) {
	src := []byte("//go:build secure\n\npackage a\n")
	if _, _, err := applyConstraint("a/x_vuln.go", src, gt.Vulnerable); err == nil {
		t.Error("a _vuln.go file with a 'secure' constraint must be rejected")
	}
	if _, _, err := applyConstraint("a/x.go", src, gt.Secure); err == nil {
		t.Error("a 'secure' constraint on a non-variant file must be rejected")
	}
}

func TestUnifiedDiff(t *testing.T) {
	a := []byte("1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n")
	b := []byte("1\n2\n3\n4\nfive\n6\n7\n8\n9\n10\n")
	want := "--- a/f\n+++ b/f\n@@ -2,7 +2,7 @@\n 2\n 3\n 4\n-5\n+five\n 6\n 7\n 8\n"
	if got := string(unifiedDiff("a/f", "b/f", a, b)); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestCheckReadme(t *testing.T) {
	realCase := &gt.Case{ID: "VA-X-01", Title: "T"}
	trap := &gt.Case{ID: "VA-X-02", Title: "T", Trap: true}
	ok := "# VA-X-01: T\n\n## Summary\n\na\n\n## Impact\n\nb\n\n## Where\n\nc\n\n## Exploitation\n\nd\n\n## Fix\n\ne\n"
	if err := checkReadme(realCase, []byte(ok)); err != nil {
		t.Errorf("valid README rejected: %v", err)
	}
	if err := checkReadme(realCase, []byte(ok+"\n## Notes\n\nf\n")); err != nil {
		t.Errorf("optional Notes rejected: %v", err)
	}
	for name, c := range map[string]struct {
		c  *gt.Case
		md string
	}{
		"wrong title":     {realCase, strings.Replace(ok, "# VA-X-01: T", "# Something", 1)},
		"missing section": {realCase, strings.Replace(ok, "## Impact\n\nb\n\n", "", 1)},
		"wrong order":     {realCase, strings.Replace(strings.Replace(ok, "## Impact", "## TMP", 1), "## Where", "## Impact", 1)},
		"empty section":   {realCase, strings.Replace(ok, "\n\nb\n", "\n", 1)},
		"hints in readme": {realCase, ok + "\n## Hints\n\n1. x\n"},
		"second h1":       {realCase, ok + "\n# Again\n"},
		"real for trap":   {trap, strings.Replace(ok, "VA-X-01", "VA-X-02", 1)},
	} {
		if err := checkReadme(c.c, []byte(c.md)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestNeutralName(t *testing.T) {
	for src, want := range map[string][2]string{
		"internal/a/find_vuln.go":           {"internal/a/find.go", ""},
		"internal/a/find_secure.go":         {"", "internal/a/find.go"},
		".github/workflows/ci.vuln.yml":     {".github/workflows/ci.yml", ""},
		"deploy/production/Dockerfile.vuln": {"deploy/production/Dockerfile", ""},
		"go.vuln.mod":                       {"go.mod", ""},
		"go.mod":                            {"go.mod", "go.mod"},
		"web/src/Bio.secure.tsx":            {"", "web/src/Bio.tsx"},
	} {
		for i, v := range []string{gt.Vulnerable, gt.Secure} {
			dst, keep, err := neutralName(src, v)
			if err != nil {
				t.Fatal(err)
			}
			if !keep {
				dst = ""
			}
			if dst != want[i] {
				t.Errorf("neutralName(%q, %s) = %q, want %q", src, v, dst, want[i])
			}
		}
	}
}

func TestCheckCoverage(t *testing.T) {
	var cases []gt.Entry
	for i, o := range owaspCategories {
		for j := range 2 {
			d := []string{"easy", "medium", "hard"}[(i+j)%3]
			cases = append(cases, gt.Entry{Status: "v1", OWASP: []string{o}, Difficulty: d, DetectableBy: []string{toolClasses[(i*2+j)%len(toolClasses)]}})
		}
		cases = append(cases, gt.Entry{Status: "v1", Trap: true, OWASP: []string{o}, Difficulty: "medium"})
	}
	if p := checkCoverage(cases); len(p) > 0 {
		t.Fatalf("complete catalogue rejected: %v", p)
	}
	cases[0].Status = "pool"
	if p := checkCoverage(cases); len(p) != 1 {
		t.Errorf("a category with one real case: problems %v, want one", p)
	}
}

// A file that differs between the trees must belong to a case's fix diff,
// and a fix_files entry must differ between the trees.
func TestCheckFixFiles(t *testing.T) {
	r, err := export(fixture, "test")
	if err != nil {
		t.Fatal(err)
	}
	if p := checkFixFiles(r, nil); len(p) != 0 {
		t.Fatalf("fixture: %v", p)
	}
	var demo *gt.Case
	for _, cd := range r.cases {
		if cd.c.ID == "VA-DEMO-01" {
			demo = cd.c
		}
	}
	demo.FixFiles = nil
	if p := checkFixFiles(r, nil); len(p) != 1 || !strings.Contains(p[0], "go.mod differs") {
		t.Errorf("uncovered go.mod: got %v", p)
	}
	demo.FixFiles = []string{"go.mod", "LICENSE"}
	if p := checkFixFiles(r, nil); len(p) != 1 || !strings.Contains(p[0], `fix_files "LICENSE" does not differ`) {
		t.Errorf("unchanged fix_files entry: got %v", p)
	}
}

// A file that differs between the trees and belongs to no case must be
// listed in beyondCases, and only such a file may be.
func TestCheckBeyondCases(t *testing.T) {
	r, err := export(fixture, "test")
	if err != nil {
		t.Fatal(err)
	}
	const extra = "internal/shop/extra.go"
	r.trees[gt.Vulnerable].files[extra] = &file{data: []byte("package shop\n")}
	r.trees[gt.Secure].files[extra] = &file{data: []byte("package shop\n\nconst limit = 10\n")}
	for _, tc := range []struct {
		name   string
		beyond []string
		want   string // part of the only problem; empty for none
	}{
		{"listed", []string{extra}, ""},
		{"not listed", nil, extra + " differs between the trees"},
		{"another file listed", []string{extra, "LICENSE"}, `"LICENSE" does not differ`},
		{"unknown file listed", []string{extra, "internal/shop/none.go"}, `"internal/shop/none.go" does not differ`},
		{"file with a marker", []string{extra, "internal/shop/find.go"}, `"internal/shop/find.go" belongs to a case`},
		{"file in fix_files", []string{extra, "go.mod"}, `"go.mod" belongs to a case`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := checkFixFiles(r, tc.beyond)
			if tc.want == "" {
				if len(p) != 0 {
					t.Errorf("problems %v, want none", p)
				}
				return
			}
			if len(p) != 1 || !strings.Contains(p[0], tc.want) {
				t.Errorf("problems %v, want one with %q", p, tc.want)
			}
		})
	}
}
