package main

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

// lineTolerance is the ±lines rule of the match policy (VulnBench).
const lineTolerance = 2

// Results is the results file (gobreakx-results-<ver>-<date>.json).
type Results struct {
	SchemaVersion int          `json:"schemaVersion"`
	Gobreakx      Release      `json:"gobreakx"`
	Date          string       `json:"date"`
	MatchPolicy   string       `json:"matchPolicy"`
	Tools         []ToolResult `json:"tools"`
}

// Release identifies the measured gobreakx release.
type Release struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

// ToolResult is the score of one tool.
type ToolResult struct {
	Name       string             `json:"name"`
	Class      string             `json:"class,omitempty"`
	Version    string             `json:"version"`
	Digest     string             `json:"digest"`
	Image      string             `json:"image,omitempty"`
	Config     string             `json:"config,omitempty"`
	Format     string             `json:"format,omitempty"`
	Command    string             `json:"command"`
	Seconds    map[string]float64 `json:"durationSeconds"`
	RuleCWE    map[string][]int   `json:"ruleCWE,omitempty"`
	DefaultCWE []int              `json:"defaultCWE,omitempty"`
	MinLevel   string             `json:"minLevel,omitempty"`
	Addons     []Addon            `json:"addons,omitempty"`
	// Claims says what the tool's source claims to detect (claims.go);
	// absent for a tool RuleMapX does not cover.
	Claims *Claims      `json:"claims,omitempty"`
	Cases  []CaseResult `json:"cases"`
	// Metrics count the cases in the tool class's scope; MetricsAll count
	// every case the tool can be measured on (request tools: every case
	// with request coordinates), for comparison.
	Metrics      map[string]Metrics            `json:"metrics"`
	MetricsAll   map[string]Metrics            `json:"metricsAllCases"`
	Breakdown    map[string]map[string]Metrics `json:"breakdown"`
	LocationOnly []Located                     `json:"locationOnly"`
	Unclassified []Located                     `json:"unclassified"`
}

// Addon is one add-on of the tool instance that ran the scan (ZAP:
// autoupdate/view/installedAddons).
type Addon struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Status  string `json:"status"` // release | beta | alpha
}

// CaseResult is the outcome of one case in both variants.
type CaseResult struct {
	ID      string            `json:"id"`
	Trap    bool              `json:"trap"`
	Outcome map[string]string `json:"outcome"` // variant → TP | FN | FP | TN | NA
	// InScope is false for a case outside the tool class's scope: its
	// outcome is NA in the main numbers; OutcomeAll is what it would be.
	InScope    bool                 `json:"inScope"`
	OutcomeAll map[string]string    `json:"outcomeAllCases,omitempty"`
	Hits       map[string][]finding `json:"hits,omitempty"`
	Extra      map[string]int       `json:"extraFindings,omitempty"`
	Claim      *CaseClaim           `json:"claim,omitempty"`
	foundBy    string               // strongest claim of the rules that hit the vulnerable variant
	owasp      []string
	cwe        int
	diff       string
	detector   []string
}

// Located is a finding outside the main numbers, with its variant.
type Located struct {
	Variant string `json:"variant"`
	Case    string `json:"case,omitempty"`
	// KnownNoise is the id of the known-noise.yaml entry that explains an
	// unclassified finding; empty means not reviewed yet.
	KnownNoise string `json:"knownNoise,omitempty"`
	finding
}

// Metrics are the confusion counts and the derived rates. A rate is nil
// when its denominator is zero.
type Metrics struct {
	TP        int      `json:"tp"`
	FN        int      `json:"fn"`
	FP        int      `json:"fp"`
	TN        int      `json:"tn"`
	Precision *float64 `json:"precision"`
	Recall    *float64 `json:"recall"`
	F1        *float64 `json:"f1"`
	FPR       *float64 `json:"fpr"`
	YoudenJ   *float64 `json:"youdenJ"`
}

func (m *Metrics) add(outcome string) {
	switch outcome {
	case "TP":
		m.TP++
	case "FN":
		m.FN++
	case "FP":
		m.FP++
	case "TN":
		m.TN++
	}
}

func ratio(a, b int) *float64 {
	if b == 0 {
		return nil
	}
	r := float64(a) / float64(b)
	return &r
}

func (m *Metrics) finish() {
	m.Precision = ratio(m.TP, m.TP+m.FP)
	m.Recall = ratio(m.TP, m.TP+m.FN)
	m.FPR = ratio(m.FP, m.FP+m.TN)
	if m.Precision != nil && m.Recall != nil && *m.Precision+*m.Recall > 0 {
		f := 2 * *m.Precision * *m.Recall / (*m.Precision + *m.Recall)
		m.F1 = &f
	}
	if m.Recall != nil && m.FPR != nil {
		j := *m.Recall - *m.FPR
		m.YoudenJ = &j
	}
}

// near reports whether a finding is on a location of the case: the same
// file and a line within the tolerance, or for a go.mod requirement, a
// finding in go.mod or go.sum that names the required module.
func near(f finding, locs []gt.Location) bool {
	for _, l := range locs {
		if l.Commit != "" && f.Commit != "" && l.Commit != f.Commit {
			continue
		}
		if l.Module != "" && (f.File == l.File || f.File == path.Join(path.Dir(l.File), "go.sum")) && namesModule(f.text, l.Module) {
			return true
		}
		if f.File == l.File && f.Line >= l.Line-lineTolerance && f.Line <= l.Line+lineTolerance {
			return true
		}
	}
	return false
}

// namesModule reports whether text mentions module path m as a whole path
// or as the module of a package path ("m/sub"), not as the prefix of a
// longer module path ("m2", "m/v2").
func namesModule(text, m string) bool {
	for i := 0; ; {
		j := strings.Index(text[i:], m)
		if j < 0 {
			return false
		}
		end := i + j + len(m)
		// A "/" may precede the path (purls: pkg:golang/<module>@<version>).
		before := i+j == 0 || text[i+j-1] == '/' || !modulePathByte(text[i+j-1])
		after := end == len(text) || !modulePathByte(text[end]) ||
			// m.Symbol: an exported identifier of the package at the module root
			text[end] == '.' && end+1 < len(text) && text[end+1] >= 'A' && text[end+1] <= 'Z'
		if end < len(text) && text[end] == '/' {
			// m/sub: a package of m unless the next element is a major
			// version suffix (m/v2 is another module).
			rest := text[end+1:]
			k := 0
			for k < len(rest) && modulePathByte(rest[k]) && rest[k] != '/' {
				k++
			}
			after = !majorRE.MatchString(rest[:k])
		}
		if before && after {
			return true
		}
		i = end
	}
}

var majorRE = regexp.MustCompile(`^v[0-9]+$`)

func modulePathByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("-._~/", b) >= 0
}

// ruleCWE looks a rule up in a rule→CWE map: an exact key, or the longest
// key ending in "*" that is a prefix of the rule.
func ruleCWE(m map[string][]int, rule string) ([]int, bool) {
	if c, ok := m[rule]; ok {
		return c, true
	}
	best := ""
	for k := range m {
		if p, ok := strings.CutSuffix(k, "*"); ok && strings.HasPrefix(rule, p) && len(k) > len(best) {
			best = k
		}
	}
	if best == "" {
		return nil, false
	}
	return m[best], true
}

// withCWE gives a finding without CWEs the run's mapped or default CWEs.
func withCWE(f finding, tr *ToolRun) finding {
	if len(f.CWE) > 0 {
		return f
	}
	f.CWE = []int{} // an empty list, never null, in the results
	if c, ok := ruleCWE(tr.RuleCWE, f.Rule); ok {
		f.CWE, f.CWESource = slices.Clone(c), "rule-map"
	} else if len(tr.DefaultCWE) > 0 {
		f.CWE, f.CWESource = slices.Clone(tr.DefaultCWE), "class-default"
	}
	return f
}

func accepted(f finding, e *gt.Entry) bool {
	for _, c := range f.CWE {
		if slices.Contains(e.CWE.Accepted, c) {
			return true
		}
	}
	return false
}

// score applies the match policy to one tool's findings.
func score(g *gt.GroundTruth, tr ToolRun, findings map[string][]finding) ToolResult {
	res := ToolResult{
		Name: tr.Name, Class: tr.Class, Version: tr.Version, Digest: tr.Digest, Image: tr.Image, Config: tr.Config, Format: tr.Format, Command: tr.Command, Seconds: tr.Seconds,
		RuleCWE: tr.RuleCWE, DefaultCWE: tr.DefaultCWE, MinLevel: tr.MinLevel, Addons: tr.Addons,
		Metrics: map[string]Metrics{}, MetricsAll: map[string]Metrics{}, Breakdown: map[string]map[string]Metrics{},
		LocationOnly: []Located{}, Unclassified: []Located{},
	}
	cases := make([]CaseResult, len(g.Cases))
	for i, e := range g.Cases {
		cases[i] = CaseResult{
			ID: e.ID, Trap: e.Trap, Outcome: map[string]string{}, OutcomeAll: map[string]string{}, Hits: map[string][]finding{}, Extra: map[string]int{},
			InScope: e.InScope(tr.Class),
			owasp:   e.OWASP, cwe: e.CWE.Primary, diff: e.Difficulty, detector: e.DetectableBy,
		}
	}
	dast := requestFormat(tr.Format)
	patterns := make([]*regexp.Regexp, len(g.Cases))
	for i, e := range g.Cases {
		if e.HTTP != nil {
			patterns[i] = pathPattern(e.HTTP.Path)
		}
	}
	// on reports whether finding f is on a location of case i in variant v.
	on := func(f finding, i int, v string) bool {
		if dast {
			return patterns[i] != nil && onRequest(f, g.Cases[i].HTTP, patterns[i])
		}
		return near(f, g.Cases[i].Variants[v].Locations)
	}
	for _, v := range gt.Variants {
		for _, f := range findings[v] {
			f = withCWE(f, &tr)
			matched, locatedOnly := -1, -1
			for i := range g.Cases {
				e := &g.Cases[i]
				if !on(f, i, v) {
					continue
				}
				if accepted(f, e) {
					matched = i
					break
				}
				if len(f.CWE) == 0 && locatedOnly < 0 {
					locatedOnly = i
				}
			}
			switch {
			case matched >= 0:
				c := &cases[matched]
				if tr.claims != nil {
					f.Claim = tr.claims.ofRule(f.Rule, &g.Cases[matched])
					if v == gt.Vulnerable {
						c.foundBy = strongest(c.foundBy, f.Claim)
					}
				}
				if len(c.Hits[v]) == 0 {
					c.Hits[v] = []finding{f}
				} else {
					c.Extra[v]++ // further findings on a hit case count once (rule 3)
				}
			case locatedOnly >= 0:
				if tr.claims != nil {
					f.Claim = tr.claims.ofRule(f.Rule, &g.Cases[locatedOnly])
				}
				res.LocationOnly = append(res.LocationOnly, Located{Variant: v, Case: g.Cases[locatedOnly].ID, finding: f})
			default:
				if tr.claims != nil && !tr.claims.known(f.Rule) {
					f.Claim = claimUnknown
				}
				res.Unclassified = append(res.Unclassified, Located{Variant: v, finding: f})
			}
		}
	}
	combined, combinedAll := Metrics{}, Metrics{}
	for i, e := range g.Cases {
		c := &cases[i]
		for _, v := range gt.Variants {
			hit := len(c.Hits[v]) > 0
			var all string
			switch {
			case dast && e.HTTP == nil:
				all = "NA" // no request coordinates: not measurable by a DAST tool
			case e.Variants[v].Real && hit:
				all = "TP"
			case e.Variants[v].Real:
				all = "FN"
			case hit:
				all = "FP"
			default:
				all = "TN"
			}
			o := all
			if !c.InScope {
				o = "NA"
			}
			c.Outcome[v], c.OutcomeAll[v] = o, all
			m := res.Metrics[v]
			m.add(o)
			res.Metrics[v] = m
			combined.add(o)
			ma := res.MetricsAll[v]
			ma.add(all)
			res.MetricsAll[v] = ma
			combinedAll.add(all)
			for dim, keys := range map[string][]string{
				"owasp":      c.owasp,
				"cwe":        {strconv.Itoa(c.cwe)},
				"difficulty": {c.diff},
				"detector":   detectorKeys(c),
			} {
				if res.Breakdown[dim] == nil {
					res.Breakdown[dim] = map[string]Metrics{}
				}
				for _, k := range keys {
					bm := res.Breakdown[dim][k]
					bm.add(o)
					res.Breakdown[dim][k] = bm
				}
			}
		}
		if tr.claims != nil {
			c.Claim = tr.claims.ofCase(&g.Cases[i], c.foundBy, !c.Trap && c.OutcomeAll[gt.Vulnerable] != "NA")
		}
		if len(c.Hits) == 0 {
			c.Hits = nil
		}
		if len(c.Extra) == 0 {
			c.Extra = nil
		}
		if c.InScope {
			c.OutcomeAll = nil
		}
	}
	res.Metrics["combined"] = combined
	res.MetricsAll["combined"] = combinedAll
	for _, ms := range []map[string]Metrics{res.Metrics, res.MetricsAll} {
		for k, m := range ms {
			m.finish()
			ms[k] = m
		}
	}
	for _, dim := range res.Breakdown {
		for k, m := range dim {
			m.finish()
			dim[k] = m
		}
	}
	sortLocated(res.LocationOnly)
	sortLocated(res.Unclassified)
	res.Cases = cases
	if tr.claims != nil {
		res.Claims = tr.claims.summarize(cases)
	}
	return res
}

func detectorKeys(c *CaseResult) []string {
	if c.Trap {
		return []string{"trap"}
	}
	return c.detector
}

func sortLocated(l []Located) {
	sort.Slice(l, func(i, j int) bool {
		a, b := l[i], l[j]
		if a.Variant != b.Variant {
			return a.Variant > b.Variant // vulnerable first
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.URL != b.URL {
			return a.URL < b.URL
		}
		return a.Rule < b.Rule
	})
}

// cell is a per-case outcome; a hit outside the scope shows what it hit.
func cell(c CaseResult, v string) string {
	o := c.Outcome[v]
	if a := c.OutcomeAll[v]; o == "NA" && (a == "TP" || a == "FP") {
		return "NA (" + a + ")"
	}
	return o
}

func pct(p *float64) string {
	if p == nil {
		return "–"
	}
	return fmt.Sprintf("%.0f%%", *p*100)
}

func num(p *float64) string {
	if p == nil {
		return "–"
	}
	return fmt.Sprintf("%.2f", *p)
}

// markdown renders the results for the README and articles.
func markdown(r *Results) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# gobreakx %s — scanner results (%s)\n\n", r.Gobreakx.Version, r.Date)
	fmt.Fprintf(&b, "Commit `%s`. Match policy: %s.\n\n", r.Gobreakx.Commit, r.MatchPolicy)
	b.WriteString("Each tool is scored on the cases in its class's scope: real cases whose `detectableBy` names the class, and traps that lure it. ")
	b.WriteString("The last columns count every case, for comparison.\n\n")
	b.WriteString("| Tool | Class | Version | Variant | TP | FN | FP | TN | Precision | Recall | F1 | FPR | Youden J | All cases: TP / FN / FP / TN |\n")
	b.WriteString("|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, t := range r.Tools {
		for _, v := range []string{gt.Vulnerable, gt.Secure, "combined"} {
			m, a := t.Metrics[v], t.MetricsAll[v]
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %d | %d | %d | %s | %s | %s | %s | %s | %d / %d / %d / %d |\n",
				t.Name, t.Class, t.Version, v, m.TP, m.FN, m.FP, m.TN, pct(m.Precision), pct(m.Recall), num(m.F1), pct(m.FPR), num(m.YoudenJ),
				a.TP, a.FN, a.FP, a.TN)
		}
	}
	b.WriteString("\n## Per case\n\nOne table per tool class, with the cases in that class's scope; each cell is vulnerable / secure.\n")
	for _, class := range append(slices.Clone(gt.ToolClasses), "") {
		var tools []ToolResult
		for _, t := range r.Tools {
			if t.Class == class {
				tools = append(tools, t)
			}
		}
		if len(tools) == 0 {
			continue
		}
		title := class
		if title == "" {
			title = "no class"
		}
		fmt.Fprintf(&b, "\n### %s\n\n| Case | Trap |", title)
		for _, t := range tools {
			fmt.Fprintf(&b, " %s |", t.Name)
		}
		b.WriteString("\n|---|---|" + strings.Repeat("---|", len(tools)) + "\n")
		for i, c := range tools[0].Cases {
			if !c.InScope {
				continue
			}
			trap := ""
			if c.Trap {
				trap = "yes"
			}
			fmt.Fprintf(&b, "| %s | %s |", c.ID, trap)
			for _, t := range tools {
				fmt.Fprintf(&b, " %s / %s |", cell(t.Cases[i], gt.Vulnerable), cell(t.Cases[i], gt.Secure))
			}
			b.WriteString("\n")
		}
		var outside []string
		for _, t := range tools {
			for _, c := range t.Cases {
				for _, v := range gt.Variants {
					if a := c.OutcomeAll[v]; !c.InScope && (a == "TP" || a == "FP") {
						outside = append(outside, fmt.Sprintf("%s: %s %s (%s)", t.Name, c.ID, a, v))
					}
				}
			}
		}
		if len(outside) > 0 {
			b.WriteString("\nHits outside the scope: " + strings.Join(outside, "; ") + ".\n")
		}
	}
	b.WriteString(claimsMarkdown(r))
	b.WriteString("\n## Outside the main numbers\n\n| Tool | Location-only (no CWE) | Unclassified (vuln / secure) | Of these not reviewed |\n|---|---:|---:|---:|\n")
	for _, t := range r.Tools {
		uv, us, open := 0, 0, 0
		for _, u := range t.Unclassified {
			if u.Variant == gt.Vulnerable {
				uv++
			} else {
				us++
			}
			if u.KnownNoise == "" {
				open++
			}
		}
		fmt.Fprintf(&b, "| %s | %d | %d / %d | %d |\n", t.Name, len(t.LocationOnly), uv, us, open)
	}
	b.WriteString("\nNA: outside the tool's scope; NA (TP) or NA (FP): outside the scope, but hit. ")
	b.WriteString("Unclassified findings are not counted as false positives; they are reviewed by hand (MATCH-POLICY.md, rule 4).\n")
	return b.String()
}
