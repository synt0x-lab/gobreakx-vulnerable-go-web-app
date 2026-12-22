package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

// rmxDir writes RuleMapX files with a matching SHA256SUMS.
func rmxDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	var sums strings.Builder
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(files[name]), 0o600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256([]byte(files[name])), name)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func ptr[T any](v T) *T { return &v }

func mustClaims(t *testing.T, tr *ToolRun, dir string) *claimSet {
	t.Helper()
	cs, err := newClaimSet(tr, dir)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func gosecRun(version, config string) *ToolRun {
	return &ToolRun{Name: "gosec", Class: "sast", Version: version, RuleMapX: &ClaimRef{
		Tool: "gosec", ToolVersion: version, Languages: []string{"go"}, Runs: []ClaimRun{{Run: "source", Configuration: &config}},
	}}
}

func gosecDir(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/gosec-2.30.0.json")
	if err != nil {
		t.Fatal(err)
	}
	return rmxDir(t, map[string]string{"gosec-2.30.0.json": string(data)})
}

// TestGosecSupplement: the released RuleMapX file of gosec 2.30.0 (a copy in
// testdata) gives exactly the three CWEs the hand-kept table had, and they
// score a finding without a CWE.
func TestGosecSupplement(t *testing.T) {
	dir := gosecDir(t)
	tr := gosecRun("2.30.0", "default")
	cs := mustClaims(t, tr, dir)
	want := map[string][]int{"G116": {838}, "G121": {346}, "G710": {601}}
	if got := cs.supplement(); !maps.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("supplement %v, want %v", got, want)
	}
	if err := addSupplement(tr, cs.supplement()); err != nil {
		t.Fatal(err)
	}
	if f := withCWE(finding{Rule: "G710"}, tr); !slices.Equal(f.CWE, []int{601}) || f.CWESource != "rule-map" {
		t.Errorf("G710 finding %+v, want CWE-601 from the rule map", f)
	}
	if err := addSupplement(&ToolRun{RuleCWE: map[string][]int{"G710": {20}}}, want); err == nil {
		t.Error("a rule map that differs from RuleMapX was accepted")
	}

	// Another version has no file here: no supplement, every claim unknown.
	tr = gosecRun("2.31.0", "default")
	cs = mustClaims(t, tr, dir)
	if m := cs.supplement(); len(m) != 0 || cs.out.Status != "unavailable" || len(cs.out.warnings()) != 1 {
		t.Errorf("2.31.0: supplement %v, claims %+v; want none, unavailable with a warning", m, cs.out)
	}
	if c := cs.ofCase(&testGT().Cases[0], "", true); c.Status != "unknown" || c.Result != "claim-unknown" || c.RuleCount != nil {
		t.Errorf("2.31.0: claim %+v, want unknown", c)
	}
}

func TestClaimsRefuse(t *testing.T) {
	dir := gosecDir(t)
	if _, err := newClaimSet(gosecRun("2.30.0", "default"), ""); err == nil {
		t.Error("a run with ruleMapX was scored without -rulemapx")
	}
	tr := gosecRun("2.30.0", "default")
	tr.Version = "2.31.0"
	if _, err := newClaimSet(tr, dir); err == nil {
		t.Error("a ruleMapX of another version than the measured one was accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "gosec-2.30.0.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newClaimSet(gosecRun("2.30.0", "default"), dir); err == nil {
		t.Error("a file that does not match SHA256SUMS was accepted")
	}
	// A configuration RuleMapX does not have is not replaced by the default.
	cs := mustClaims(t, gosecRun("2.30.0", "strict"), gosecDir(t))
	if cs.out.Status != "unavailable" || cs.out.Runs[0].Configuration != nil || cs.out.Runs[0].Reason == "" {
		t.Errorf("unknown configuration: %+v", cs.out)
	}
}

func rec(id, cwe, langs, ref, path string, included map[string]string) string {
	var c []string
	for _, n := range slices.Sorted(maps.Keys(included)) {
		c = append(c, fmt.Sprintf(`{"name":%q,"included":%s}`, n, included[n]))
	}
	return fmt.Sprintf(`{"ruleId":%q,"cwe":[%s],"languages":[%s],"configurations":[%s],"anomalies":[],"source":{"repo":"r","ref":%q,"path":%q}}`,
		id, cwe, langs, strings.Join(c, ","), ref, path)
}

func rmx(tool, version, configs, sources string, recs ...string) string {
	return fmt.Sprintf(`{"schemaVersion":"1.3.0","datasetVersion":"0.1.0","tools":[{"tool":%q,"toolVersion":%q,"configurations":%s,"sources":%s}],"records":[%s]}`,
		tool, version, configs, sources, strings.Join(recs, ","))
}

const zapGaps = `[{"name":"default","gaps":[]},{"name":"api-scan","gaps":[
	{"component":"pscanrulesBeta","code":"version-not-pinned"},
	{"component":"ascanrules","code":"updated-at-runtime"},
	{"component":"pscanrules","code":"updated-at-runtime"},
	{"component":"graphql","code":"not-extracted","alertIds":["50007"]}]}]`

const zapSources = `[{"name":"zaproxy","kind":"tool","version":"2.17.1","repo":"r","ref":"v2.17.1"},
	{"name":"ascanrules","kind":"add-on","version":"84","repo":"r","ref":"ascanrules-v84"},
	{"name":"pscanrules","kind":"add-on","version":"79.0.0","repo":"r","ref":"pscanrules-v79"},
	{"name":"commonlib","kind":"library","version":"1.44.0","repo":"r","ref":"commonlib-v1.44.0"}]`

func zapClaims(t *testing.T, addons []Addon) *claimSet {
	t.Helper()
	on, off := map[string]string{"api-scan": "true", "default": "true"}, map[string]string{"api-scan": "false", "default": "true"}
	dir := rmxDir(t, map[string]string{"zap-2.17.1.json": rmx("zap", "2.17.1", zapGaps, zapSources,
		rec("40018", "89", "", "ascanrules-v84", "a", on),
		rec("10202", "352", "", "pscanrules-v79", "b", on),
		rec("6", "22", "", "ascanrules-v84", "c", off),
		rec("100000", "388", "", "v2.17.1", "d", on))})
	return mustClaims(t, &ToolRun{Name: "zap", Class: "dast", Version: "2.17.1", Addons: addons, RuleMapX: &ClaimRef{
		Tool: "zap", ToolVersion: "2.17.1", Runs: []ClaimRun{{Run: "openapi", Configuration: ptr("api-scan")}},
	}}, dir)
}

func component(cs *claimSet, id string) string {
	for _, c := range cs.out.Components {
		if c.ID == id {
			return c.Status
		}
	}
	return ""
}

func TestZAPClaims(t *testing.T) {
	entry := func(cwe int) *gt.Entry { return &gt.Entry{CWE: gt.CWE{Primary: cwe, Accepted: []int{cwe}}} }
	match := []Addon{{ID: "ascanrules", Version: "84.0.0"}, {ID: "commonlib", Version: "1.45.0"}, {ID: "graphql", Version: "0.35.0"}, {ID: "pscanrules", Version: "79.0.0"}}

	cs := zapClaims(t, match)
	for id, want := range map[string]string{"ascanrules": "match", "pscanrules": "match", "pscanrulesBeta": "not-installed", "graphql": "not-extracted", "commonlib": ""} {
		if got := component(cs, id); got != want {
			t.Errorf("matching add-ons: %s is %q, want %q", id, got, want)
		}
	}
	if w := cs.out.warnings(); len(w) != 0 {
		t.Errorf("matching add-ons: warnings %q", w)
	}
	// 100000-1 and 100000-2 are alerts of 100000; graphql's 50007 and other
	// alerts without a record have no claim data.
	for rule, want := range map[string]bool{"100000-1": true, "100000-2": true, "100000": true, "40018": true, "50007": false, "50007-1": false, "6": false, "999": false} {
		if got := cs.known(rule); got != want {
			t.Errorf("known(%s) = %v, want %v", rule, got, want)
		}
	}
	// Rule 6 runs in the default configuration only: no claim here.
	if c := cs.ofCase(entry(22), "", true); c.Status != "not-claimed" || c.Result != "not-claimed-not-found" {
		t.Errorf("CWE-22: %+v", c)
	}
	if c := cs.ofCase(entry(89), claimPrimary, true); c.Result != "claimed-found" || *c.RuleCount != 1 || c.CVERuleCount != nil {
		t.Errorf("CWE-89: %+v", c)
	}
	if c := cs.ofCase(entry(400), cs.ofRule("50007", entry(400)), true); c.Result != "claim-unknown" {
		t.Errorf("found by a not-extracted alert: %+v, want claim-unknown", c)
	}

	for name, addons := range map[string][]Addon{
		"version-differs": {{ID: "ascanrules", Version: "85.0.0"}, match[2], match[3]},
		"not-installed":   {match[2], match[3]},
	} {
		cs := zapClaims(t, addons)
		if got := component(cs, "ascanrules"); got != name {
			t.Errorf("ascanrules is %s, want %s", got, name)
		}
		if len(cs.out.warnings()) != 1 {
			t.Errorf("%s: warnings %q, want one", name, cs.out.warnings())
		}
		if got := cs.ofRule("40018", entry(89)); got != claimUnknown {
			t.Errorf("%s: claim of 40018 is %s, want unknown", name, got)
		}
		if c := cs.ofCase(entry(89), claimUnknown, true); c.Result != "claim-unknown" {
			t.Errorf("%s: CWE-89 %+v, want claim-unknown", name, c)
		}
		if c := cs.ofCase(entry(352), "", true); c.Result != "claimed-not-found" {
			t.Errorf("%s: CWE-352 of a matching add-on: %+v", name, c)
		}
	}

	beta := append(slices.Clone(match), Addon{ID: "pscanrulesBeta", Version: "50.0.0"})
	if got := component(zapClaims(t, beta), "pscanrulesBeta"); got != "not-pinned" {
		t.Errorf("installed pscanrulesBeta is %s, want not-pinned", got)
	}
	cs = zapClaims(t, nil)
	if c := cs.ofCase(entry(89), claimUnknown, true); cs.out.Status != "unavailable" || c.Result != "claim-unknown" {
		t.Errorf("no add-on list: %+v, %+v; want unavailable, unknown", cs.out, c)
	}
}

func TestNormalVersion(t *testing.T) {
	for in, want := range map[string]string{"84": "84.0.0", "v84": "84.0.0", "84.0.0": "84.0.0", "0.44.0": "0.44.0", "v0.44.0": "0.44.0", "": ""} {
		if got := normalVersion(in); got != want {
			t.Errorf("normalVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func nucleiClaims(t *testing.T, base *string) *claimSet {
	t.Helper()
	def, dast := map[string]string{"dast": "false", "default": "true"}, map[string]string{"dast": "true", "default": "false"}
	dir := rmxDir(t, map[string]string{"nuclei-10.5.3.json": rmx("nuclei", "10.5.3", `[{"name":"default","gaps":[]},{"name":"dast","gaps":[]}]`,
		`[{"name":"nuclei-templates","kind":"tool","version":"10.5.3","repo":"r","ref":"t"},{"name":"nuclei","kind":"tool","version":"3.11.1","repo":"r","ref":"e"}]`,
		rec("CVE-2020-1", "22", "", "t", "http/cves/2020/CVE-2020-1.yaml", def),
		rec("CNVD-2020-1", "22", "", "t", "http/x/CNVD-2020-1.yaml", def),
		rec("spring", "22", "", "t", "dast/cves/2022/x.yaml", dast),
		rec("shop-sqli", "89", "", "t", "http/shop.yaml", def),
		rec("CVE-2020-2", "89", "", "t", "http/cves/2020/CVE-2020-2.yaml", def),
		rec("sqli-error-based", "", "", "t", "dast/sqli.yaml", dast))})
	return mustClaims(t, &ToolRun{Name: "nuclei", Class: "dast", Version: "3.11.1", RuleMapX: &ClaimRef{
		Tool: "nuclei", ToolVersion: "10.5.3", Sources: map[string]string{"nuclei": "3.11.1"},
		Runs: []ClaimRun{{Run: "openapi", Configuration: ptr("dast")}, {Run: "base-url", Configuration: base}},
	}}, dir)
}

func TestNucleiClaims(t *testing.T) {
	g := testGT()
	cs := nucleiClaims(t, ptr("default"))
	c := cs.ofCase(&g.Cases[0], cs.ofRule("sqli-error-based", &g.Cases[0]), true)
	if c.Result != "claimed-found" || c.FoundBy != claimNone || *c.RuleCount != 2 || *c.CVERuleCount != 1 || c.cveOnly() {
		t.Errorf("CWE-89: %+v, want claimed-found by a rule without a claim, 1 of 2 CVE", c)
	}
	c = cs.ofCase(&g.Cases[1], "", true)
	if c.Result != "claimed-not-found" || *c.RuleCount != 3 || !c.cveOnly() {
		t.Errorf("CWE-22: %+v, want claimed-not-found by CVE templates only", c)
	}

	// One run without a configuration: what the other run's rules claim
	// stays claimed, the rest is unknown.
	cs = nucleiClaims(t, nil)
	if c := cs.ofCase(&g.Cases[1], "", true); c.Status != "claimed" || *c.RuleCount != 1 {
		t.Errorf("CWE-22 with the dast run only: %+v", c)
	}
	if c := cs.ofCase(&g.Cases[0], "", true); c.Result != "claim-unknown" {
		t.Errorf("CWE-89 with the dast run only: %+v, want claim-unknown", c)
	}
	if len(cs.out.warnings()) != 1 {
		t.Errorf("warnings %q, want one", cs.out.warnings())
	}
}

// TestClaimResults scores source findings and covers every result, the
// language rule, the schema and the Markdown section.
func TestClaimResults(t *testing.T) {
	on, null := map[string]string{"code-scanning": "true"}, map[string]string{"code-scanning": "null"}
	dir := rmxDir(t, map[string]string{"codeql-1.0.0.json": rmx("codeql", "1.0.0", `[{"name":"code-scanning","gaps":[]}]`,
		`[{"name":"codeql","kind":"tool","version":"1.0.0","repo":"r","ref":"q"}]`,
		rec("go/sql", "89", `"go"`, "q", "a", on), rec("go/nosql", "943", `"go"`, "q", "b", on), rec("go/none", "", `"go"`, "q", "c", on),
		rec("js/path", "22", `"javascript","typescript"`, "q", "d", on), rec("js/csrf", "352", `"javascript"`, "q", "e", on), rec("go/maybe", "918", `"go"`, "q", "f", null))})
	entry := func(id string, cwe int, accepted []int, file string, trap bool) gt.Entry {
		loc := []gt.Location{{Role: "sink", File: file, Line: 10}}
		e := gt.Entry{
			ID: id, Trap: trap, CWE: gt.CWE{Primary: cwe, Accepted: accepted}, DetectableBy: []string{"sast"},
			Variants: map[string]gt.VariantGT{gt.Vulnerable: {Real: !trap, Locations: loc}, gt.Secure: {Locations: loc}},
		}
		if trap {
			e.Lures = []string{"sast"}
		}
		return e
	}
	g := &gt.GroundTruth{SchemaVersion: 1, Version: "t", Cases: []gt.Entry{
		entry("VA-A-01", 89, []int{89, 943}, "a.go", false),     // hit by go/nosql and go/sql
		entry("VA-A-02", 89, []int{89, 943}, "b.go", false),     // hit by go/nosql only
		entry("VA-A-03", 89, []int{89}, "c.go", false),          // missed
		entry("VA-A-04", 564, []int{564, 943}, "d.go", false),   // go/nosql claims another accepted CWE
		entry("VA-A-05", 1, []int{1}, "e.go", false),            // go/none, CWE from the report
		entry("VA-A-06", 22, []int{22}, "f.go", false),          // claimed for JavaScript only
		entry("VA-A-07", 352, []int{352}, "g.tsx", false),       // claimed for the case's language
		entry("VA-A-08", 918, []int{918}, "h.go", false),        // included is null
		entry("VA-A-09", 2, []int{2}, "i.go", false),            // hit by a rule without a record
		entry("VA-A-10", 89, []int{89}, "j.go", true),           // trap
		entry("VA-A-11", 89, []int{89}, ".github/x.yml", false), // no language
	}}
	hit := func(rule, file string, cwe int) finding {
		return finding{Rule: rule, File: file, Line: 10, CWE: []int{cwe}}
	}
	tr := ToolRun{Name: "codeql", Class: "sast", Version: "1.0.0", Seconds: map[string]float64{"vulnerable": 1}, RuleMapX: &ClaimRef{
		Tool: "codeql", ToolVersion: "1.0.0", Languages: []string{"go", "javascript", "typescript"}, Runs: []ClaimRun{{Run: "source", Configuration: ptr("code-scanning")}},
	}}
	tr.claims = mustClaims(t, &tr, dir)
	fs := map[string][]finding{gt.Vulnerable: {
		hit("go/nosql", "a.go", 943), hit("go/sql", "a.go", 89), hit("go/nosql", "b.go", 943), hit("go/nosql", "d.go", 943),
		hit("go/none", "e.go", 1), hit("other", "i.go", 2), hit("go/sql", "j.go", 89), hit("other", "z.go", 3), hit("go/sql", "z.go", 89),
	}}
	res := score(g, tr, fs)
	want := []string{
		"claimed claimed-found primary", "claimed claimed-found accepted", "claimed claimed-not-found ", "not-claimed found-other-claim accepted",
		"not-claimed found-without-claim none", "not-claimed not-claimed-not-found ", "claimed claimed-not-found ", "unknown claim-unknown ",
		"not-claimed claim-unknown unknown", "claimed  ", "not-claimed not-claimed-not-found ",
	}
	for i, c := range res.Cases {
		if got := c.Claim.Status + " " + c.Claim.Result + " " + c.Claim.FoundBy; got != want[i] {
			t.Errorf("%s: %q, want %q", c.ID, got, want[i])
		}
	}
	if s := res.Claims.Summary; s != (ClaimSummary{
		ClaimedFound: 2, ClaimedFoundByClaimingRule: 1, ClaimedNotFound: 2, FoundOtherClaim: 1, FoundWithoutClaim: 1, NotClaimedNotFound: 2, ClaimUnknown: 2,
	}) {
		t.Errorf("summary %+v", s)
	}
	if u := res.Unclassified; len(u) != 2 || u[0].Claim != "" || u[1].Claim != claimUnknown {
		t.Errorf("unclassified %+v, want a claim only on the rule without a record", u)
	}

	// The score is the same without claims.
	tr.claims = nil
	plain := score(g, tr, fs)
	for i := range plain.Cases {
		if !maps.Equal(plain.Cases[i].Outcome, res.Cases[i].Outcome) {
			t.Errorf("%s: claims changed the outcome", plain.Cases[i].ID)
		}
	}

	r := Results{SchemaVersion: gt.SchemaVersion, Gobreakx: Release{Version: "dev", Commit: "unknown"}, Date: "2026-12-22", MatchPolicy: "test", Tools: []ToolResult{res, score(testGT(), nucleiRun(t), nil)}}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	validate(t, "../gbx-export/schema/results.schema.json", data)
	md := markdown(&r)
	for _, s := range []string{
		"| codeql | 1 | 1 | 2 | 1 | 1 | 2 | 2 |", "- Found, rule claims another accepted CWE: VA-A-04.", "- Found without claim: VA-A-05.",
		"- Claimed by CVE/CNVD templates only, not found: VA-TRAV-01 (3 of 3).", "**not a general promise**",
	} {
		if !strings.Contains(md, s) {
			t.Errorf("Markdown lacks %q", s)
		}
	}
}

func nucleiRun(t *testing.T) ToolRun {
	// No class: every case is in scope, in a table of its own.
	return ToolRun{Name: "nuclei", Version: "3.11.1", Seconds: map[string]float64{"vulnerable": 1}, claims: nucleiClaims(t, ptr("default"))}
}
