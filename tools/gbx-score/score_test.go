package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

func testGT() *gt.GroundTruth {
	loc := func(f string, l int) []gt.Location { return []gt.Location{{Role: "sink", File: f, Line: l}} }
	return &gt.GroundTruth{SchemaVersion: 1, Version: "t", Cases: []gt.Entry{
		{
			ID: "VA-SQLI-01", OWASP: []string{"A05:2025"}, CWE: gt.CWE{Primary: 89, Accepted: []int{89, 943}}, Difficulty: "easy", DetectableBy: []string{"sast"},
			Variants: map[string]gt.VariantGT{gt.Vulnerable: {Real: true, Locations: loc("a.go", 10)}, gt.Secure: {Locations: loc("a.go", 10)}},
		},
		{
			ID: "VA-TRAV-01", OWASP: []string{"A01:2025"}, CWE: gt.CWE{Primary: 22, Accepted: []int{22, 23}}, Difficulty: "easy", DetectableBy: []string{"sast"},
			Variants: map[string]gt.VariantGT{gt.Vulnerable: {Real: true, Locations: loc("b.go", 20)}, gt.Secure: {Locations: loc("b.go", 21)}},
		},
		{
			ID: "VA-TRAV-03", Trap: true, OWASP: []string{"A01:2025"}, CWE: gt.CWE{Primary: 22, Accepted: []int{22}}, Difficulty: "medium",
			Variants: map[string]gt.VariantGT{gt.Vulnerable: {Locations: loc("c.go", 5)}, gt.Secure: {Locations: loc("c.go", 5)}},
		},
	}}
}

func TestScore(t *testing.T) {
	f := func(file string, line int, cwe ...int) finding {
		return finding{Rule: "r", File: file, Line: line, CWE: cwe}
	}
	res := score(testGT(), ToolRun{Name: "x"}, map[string][]finding{
		gt.Vulnerable: {
			f("a.go", 12, 89),  // TP (within ±2)
			f("a.go", 11, 89),  // second hit on the same case: neither TP nor FP
			f("b.go", 23, 22),  // 3 lines away: unclassified, so TRAV-01 is FN
			f("c.go", 5, 22),   // trap hit: FP
			f("a.go", 10),      // no CWE: location-only
			f("z.go", 1, 798),  // unrelated: unclassified
			f("a.go", 10, 400), // wrong class at a case location: unclassified
		},
		gt.Secure: {
			f("b.go", 21, 22), // fixed sink flagged: FP
		},
	})
	want := map[string][2]string{
		"VA-SQLI-01": {"TP", "TN"},
		"VA-TRAV-01": {"FN", "FP"},
		"VA-TRAV-03": {"FP", "TN"},
	}
	for _, c := range res.Cases {
		if got := [2]string{c.Outcome[gt.Vulnerable], c.Outcome[gt.Secure]}; got != want[c.ID] {
			t.Errorf("%s: got %v, want %v", c.ID, got, want[c.ID])
		}
	}
	m := res.Metrics["combined"]
	if m.TP != 1 || m.FN != 1 || m.FP != 2 || m.TN != 2 {
		t.Errorf("combined counts %+v", m)
	}
	if *m.Precision != 1.0/3 || *m.Recall != 0.5 || *m.FPR != 0.5 || *m.YoudenJ != 0 {
		t.Errorf("combined rates p=%v r=%v fpr=%v j=%v", *m.Precision, *m.Recall, *m.FPR, *m.YoudenJ)
	}
	if len(res.LocationOnly) != 1 || len(res.Unclassified) != 3 {
		t.Errorf("location-only %d, unclassified %d", len(res.LocationOnly), len(res.Unclassified))
	}
	if res.Metrics[gt.Secure].Recall != nil {
		t.Error("recall of the secure variant has no positives and must be undefined")
	}
}

func TestReadSARIF(t *testing.T) {
	sarif := `{"runs":[{"tool":{"driver":{"rules":[
	  {"id":"G201","relationships":[{"target":{"id":"89","toolComponent":{"name":"CWE"}}}]},
	  {"id":"go.lang.security.path","properties":{"tags":["CWE-22: Improper Limitation of a Pathname","security"]}},
	  {"id":"nocwe"}]}},
	  "results":[
	  {"ruleId":"G201","locations":[{"physicalLocation":{"artifactLocation":{"uri":"/scan/gobreakx-t/internal/x.go"},"region":{"startLine":7}}}]},
	  {"ruleId":"go.lang.security.path","locations":[{"physicalLocation":{"artifactLocation":{"uri":"internal/y.go"},"region":{"startLine":3}}}]},
	  {"ruleId":"nocwe","locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///scan/gobreakx-t/z%20z.go"},"region":{"startLine":1}}}]}
	  ]}]}`
	p := filepath.Join(t.TempDir(), "x.sarif")
	if err := os.WriteFile(p, []byte(sarif), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readSARIF(p, "/scan/gobreakx-t")
	if err != nil {
		t.Fatal(err)
	}
	want := []finding{
		{Rule: "G201", File: "internal/x.go", Line: 7, CWE: []int{89}},
		{Rule: "go.lang.security.path", File: "internal/y.go", Line: 3, CWE: []int{22}},
		{Rule: "nocwe", File: "z z.go", Line: 1, CWE: []int{}},
	}
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if string(g) != string(w) {
		t.Errorf("got  %s\nwant %s", g, w)
	}
}

func TestPathPattern(t *testing.T) {
	for _, c := range []struct {
		tmpl, path string
		want       bool
	}{
		{"/api/v1/orgs/{org}/events/{eventId}/slides/{name}", "/api/v1/orgs/breakpoint/events/1/slides/..%2F..%2Fx", true},
		{"/api/v1/orgs/{org}/events/{eventId}/slides/{name}", "/api/v1/orgs/breakpoint/events/1/slides", false},
		{"/api/v1/tickets/{ticketId}", "/api/v1/tickets/7/", true},
		{"/api/v1/tickets/{ticketId}", "/api/v1/tickets/7/checkin-token", false},
		{"/debug/pprof/", "/debug/pprof/cmdline", true},
		{"/api/v1/events", "/api/v1/events.json", false},
	} {
		if got := pathPattern(c.tmpl).MatchString(c.path); got != c.want {
			t.Errorf("%s ~ %s = %v, want %v", c.tmpl, c.path, got, c.want)
		}
	}
}

func TestScoreDAST(t *testing.T) {
	g := testGT()
	g.Cases[0].HTTP = &gt.HTTP{Method: "GET", Path: "/api/v1/orgs/{org}/events", Param: &gt.Param{In: "query", Name: "q"}}
	g.Cases[2].HTTP = &gt.HTTP{Method: "POST", Path: "/api/v1/orgs/{org}/events/{eventId}/slides"}
	// VA-TRAV-01 has no request coordinates: NA for a DAST tool.
	f := func(method, url, param string, cwe int) finding {
		return finding{Rule: "z", Method: method, URL: url, Param: param, CWE: []int{cwe}}
	}
	res := score(g, ToolRun{Name: "zap", Format: formatZAP}, map[string][]finding{
		gt.Vulnerable: {
			f("GET", "/api/v1/orgs/breakpoint/events", "q", 89),          // TP
			f("GET", "/api/v1/orgs/breakpoint/events", "sort", 89),       // other parameter: unclassified
			f("POST", "/api/v1/orgs/breakpoint/events/1/slides", "", 22), // trap: FP
		},
		gt.Secure: {f("GET", "/api/v1/orgs/breakpoint/events", "q", 943)}, // fixed case: FP
	})
	want := map[string][2]string{"VA-SQLI-01": {"TP", "FP"}, "VA-TRAV-01": {"NA", "NA"}, "VA-TRAV-03": {"FP", "TN"}}
	for _, c := range res.Cases {
		if got := [2]string{c.Outcome[gt.Vulnerable], c.Outcome[gt.Secure]}; got != want[c.ID] {
			t.Errorf("%s: %v, want %v", c.ID, got, want[c.ID])
		}
	}
	if m := res.Metrics["combined"]; m.TP != 1 || m.FN != 0 || m.FP != 2 || m.TN != 1 {
		t.Errorf("combined %+v, want TP 1 FN 0 FP 2 TN 1", m)
	}
	if len(res.Unclassified) != 1 {
		t.Errorf("unclassified %d, want 1", len(res.Unclassified))
	}
}

func TestReadZAP(t *testing.T) {
	p := filepath.Join(t.TempDir(), "zap.json")
	rep := `{"site":[{"alerts":[{"pluginid":"40018","alertRef":"40018","name":"SQL Injection","cweid":"89",
	  "instances":[{"uri":"http://app:8080/api/v1/orgs/breakpoint/events?q=x","method":"GET","param":"q"},
	               {"uri":"http://app:8080/api/v1/orgs/breakpoint/events?q=y","method":"GET","param":"q"}]}]}]}`
	if err := os.WriteFile(p, []byte(rep), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readZAP(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].URL != "/api/v1/orgs/breakpoint/events" || got[0].Param != "q" || got[0].CWE[0] != 89 {
		b, _ := json.Marshal(got)
		t.Errorf("readZAP = %s", b)
	}
}

func TestNamesModule(t *testing.T) {
	const m = "github.com/golang-jwt/jwt/v5"
	for text, want := range map[string]bool{
		"Package: github.com/golang-jwt/jwt/v5\nInstalled Version: 5.2.1":    true,
		"pkg:golang/github.com/golang-jwt/jwt/v5@v5.2.1":                     true,
		"calls github.com/golang-jwt/jwt/v5.Parser.ParseUnverified":          true,
		"github.com/golang-jwt/jwt/v5/request is affected":                   true,
		"github.com/golang-jwt/jwt/v55 is affected":                          false,
		"github.com/golang-jwt/jwt/v5x":                                      false,
		"xgithub.com/golang-jwt/jwt/v5":                                      false,
		"github.com/golang-jwt/jwt/v4 and then github.com/golang-jwt/jwt/v5": true,
	} {
		if got := namesModule(text, m); got != want {
			t.Errorf("namesModule(%q) = %v, want %v", text, got, want)
		}
	}
	if namesModule("golang.org/x/oauth2/v2 is affected", "golang.org/x/oauth2") {
		t.Error("a major version suffix is another module")
	}
	if !namesModule("golang.org/x/oauth2/jws: GO-2025-3488", "golang.org/x/oauth2") {
		t.Error("a package of the module names it")
	}
}

func TestScopeAndDefaultCWE(t *testing.T) {
	g := &gt.GroundTruth{SchemaVersion: gt.SchemaVersion, Version: "dev", Cases: []gt.Entry{
		{
			ID: "VA-DEP-01", CWE: gt.CWE{Primary: 1395, Accepted: []int{1395}}, Difficulty: "easy", DetectableBy: []string{"sca"},
			Variants: map[string]gt.VariantGT{
				gt.Vulnerable: {Real: true, Locations: []gt.Location{{Role: "sink", File: "go.mod", Line: 8, Module: "github.com/golang-jwt/jwt/v5"}}},
				gt.Secure:     {Locations: []gt.Location{{Role: "sink", File: "go.mod", Line: 8, Module: "github.com/golang-jwt/jwt/v5"}}},
			},
		},
		{
			ID: "VA-DEP-02", Trap: true, Lures: []string{"sca"}, CWE: gt.CWE{Primary: 1395, Accepted: []int{1395}}, Difficulty: "medium",
			Variants: map[string]gt.VariantGT{
				gt.Vulnerable: {Locations: []gt.Location{{Role: "sink", File: "go.mod", Line: 15, Module: "golang.org/x/oauth2"}}},
				gt.Secure:     {Locations: []gt.Location{{Role: "sink", File: "go.mod", Line: 15, Module: "golang.org/x/oauth2"}}},
			},
		},
		{
			ID: "VA-SQLI-01", CWE: gt.CWE{Primary: 89, Accepted: []int{89}}, Difficulty: "easy", DetectableBy: []string{"sast"},
			Variants: map[string]gt.VariantGT{
				gt.Vulnerable: {Real: true, Locations: []gt.Location{{Role: "sink", File: "a.go", Line: 3}}},
				gt.Secure:     {Locations: []gt.Location{{Role: "sink", File: "a.go", Line: 3}}},
			},
		},
	}}
	tr := ToolRun{Name: "sca", Class: "sca", DefaultCWE: []int{1395}}
	res := score(g, tr, map[string][]finding{
		gt.Vulnerable: {
			{Rule: "GO-2025-3553", File: "go.mod", Line: 1, text: "Package: github.com/golang-jwt/jwt/v5"},
			{Rule: "GO-2025-3488", File: "go.mod", Line: 1, text: "golang.org/x/oauth2/jws"},
		},
	})
	want := map[string]string{"VA-DEP-01": "TP/TN", "VA-DEP-02": "FP/TN", "VA-SQLI-01": "NA/NA"}
	for _, c := range res.Cases {
		if got := c.Outcome[gt.Vulnerable] + "/" + c.Outcome[gt.Secure]; got != want[c.ID] {
			t.Errorf("%s: %s, want %s", c.ID, got, want[c.ID])
		}
	}
	if m := res.Metrics["combined"]; m.TP != 1 || m.FP != 1 || m.TN != 2 || m.FN != 0 {
		t.Errorf("in-scope metrics %+v", m)
	}
	if m := res.MetricsAll[gt.Vulnerable]; m.FN != 1 {
		t.Errorf("all-case metrics %+v: SQLI-01 is a miss", m)
	}
	if h := res.Cases[0].Hits[gt.Vulnerable]; len(h) != 1 || h[0].CWESource != "class-default" {
		t.Errorf("hit %+v: want the class default CWE", h)
	}
}

// TestResultsSchema checks a scored result against the published JSON
// Schema of the results file.
// gosec 2.30.0 reports G116, G121 and G710 without a CWE. The run's rule map
// supplies it, whatever the source of the map is, and never replaces a CWE
// the tool gave.
func TestRuleCWESupplement(t *testing.T) {
	sarif := `{"runs":[{"tool":{"driver":{"rules":[
	  {"id":"G710","properties":{"precision":"high","tags":["security","MEDIUM"]}},
	  {"id":"G304","relationships":[{"target":{"id":"22","toolComponent":{"name":"CWE"}}}]}]}},
	  "results":[
	  {"ruleId":"G710","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":10}}}]},
	  {"ruleId":"G304","locations":[{"physicalLocation":{"artifactLocation":{"uri":"b.go"},"region":{"startLine":20}}}]}
	  ]}]}`
	p := filepath.Join(t.TempDir(), "gosec.sarif")
	if err := os.WriteFile(p, []byte(sarif), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := readSARIF(p, "/scan")
	if err != nil {
		t.Fatal(err)
	}
	g := testGT()
	g.Cases[0].CWE = gt.CWE{Primary: 601, Accepted: []int{601}}
	run := func(m map[string][]int) ToolResult {
		return score(g, ToolRun{Name: "gosec", Class: "sast", RuleCWE: m}, map[string][]finding{gt.Vulnerable: found})
	}

	res := run(nil)
	if o := res.Cases[0].Outcome[gt.Vulnerable]; o != "FN" || len(res.LocationOnly) != 1 {
		t.Errorf("without a map: outcome %s, location-only %d; want FN, 1", o, len(res.LocationOnly))
	}

	// The G304 entry is wrong on purpose: the tool's own CWE-22 must win.
	res = run(map[string][]int{"G710": {601}, "G304": {601}})
	if o := res.Cases[0].Outcome[gt.Vulnerable]; o != "TP" || len(res.LocationOnly) != 0 {
		t.Errorf("with a map: outcome %s, location-only %d; want TP, 0", o, len(res.LocationOnly))
	}
	if h := res.Cases[0].Hits[gt.Vulnerable]; len(h) != 1 || h[0].CWESource != "rule-map" {
		t.Errorf("G710 hit %+v, want cweSource rule-map", h)
	}
	if h := res.Cases[1].Hits[gt.Vulnerable]; len(h) != 1 || h[0].CWESource != "" || len(h[0].CWE) != 1 || h[0].CWE[0] != 22 {
		t.Errorf("G304 hit %+v, want the tool's own CWE-22", h)
	}
}

func TestResultsSchema(t *testing.T) {
	g := testGT()
	res := Results{
		SchemaVersion: gt.SchemaVersion, Gobreakx: Release{Version: "dev", Commit: "unknown"}, Date: "2026-12-15", MatchPolicy: "test",
		Tools: []ToolResult{score(g, ToolRun{Name: "t", Class: "sast", Seconds: map[string]float64{"vulnerable": 1}, RuleCWE: map[string][]int{"r": {22}}}, map[string][]finding{
			gt.Vulnerable: {{Rule: "G1", File: "a.go", Line: 3, CWE: []int{89}}, {Rule: "r", File: "b.go", Line: 9}, {Rule: "x", File: "z.go", Line: 1, CWE: []int{1}}},
		})},
	}
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	validate(t, "../gbx-export/schema/results.schema.json", data)
}

// TestAddons: the add-ons of runs.json reach the results file unchanged and
// match the schema.
func TestAddons(t *testing.T) {
	g := testGT()
	addons := []Addon{{ID: "ascanrules", Version: "84.0.0", Status: "release"}, {ID: "graphql", Version: "0.35.0", Status: "alpha"}}
	tr := score(g, ToolRun{Name: "zap", Class: "dast", Format: "zap-json", Seconds: map[string]float64{"vulnerable": 1}, Addons: addons}, map[string][]finding{})
	if !slices.Equal(tr.Addons, addons) {
		t.Fatalf("addons %+v, want %+v", tr.Addons, addons)
	}
	data, err := json.Marshal(Results{SchemaVersion: gt.SchemaVersion, Gobreakx: Release{Version: "dev", Commit: "unknown"}, Date: "2026-12-21", MatchPolicy: "test", Tools: []ToolResult{tr}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"addons":[{"id":"ascanrules","version":"84.0.0","status":"release"}`)) {
		t.Errorf("results JSON %s has no addons array", data)
	}
	validate(t, "../gbx-export/schema/results.schema.json", data)
}

func validate(t *testing.T, schemaPath string, data []byte) {
	t.Helper()
	f, err := os.Open(schemaPath) //nolint:gosec // G304: test fixture path
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("results.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile("results.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Errorf("results do not match the schema: %v", err)
	}
}

func TestRuleMatches(t *testing.T) {
	for _, c := range []struct {
		pattern, rule string
		want          bool
	}{
		{"G115", "G115", true},
		{"G115", "G1150", false},
		{"CKV_SECRET_*", "CKV_SECRET_6", true},
		{"*import-text-template", "p-default.go.lang.security.audit.xss.import-text-template", true},
		{"*import-text-template", "import-text-template.x", false},
	} {
		if got := ruleMatches(c.pattern, c.rule); got != c.want {
			t.Errorf("ruleMatches(%q, %q) = %v", c.pattern, c.rule, got)
		}
	}
}
