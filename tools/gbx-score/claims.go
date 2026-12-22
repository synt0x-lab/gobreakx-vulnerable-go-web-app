package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

// Claims: did the tool claim a case's primary CWE in the configuration that
// ran, and did it find the case? The claims come from the RuleMapX file of
// the measured tool version (ADR-0021, MATCH-POLICY.md "Claims"). They are
// reported next to the score and never change it.

// ClaimRef says which RuleMapX data describes a tool run. The bench runners
// write it next to the command line it belongs to.
type ClaimRef struct {
	Tool        string `json:"tool"`
	ToolVersion string `json:"toolVersion"`
	// Sources are versions the file's sources must have besides
	// ToolVersion (Nuclei: ToolVersion is that of the templates, the engine
	// is a source).
	Sources map[string]string `json:"sources,omitempty"`
	// Languages the run analysed; empty for a request tool.
	Languages []string   `json:"languages,omitempty"`
	Runs      []ClaimRun `json:"runs"`
}

// ClaimRun is one run of the tool and the RuleMapX configuration it matches.
type ClaimRun struct {
	Run string `json:"run"`
	// Configuration is nil when no RuleMapX configuration matches the run;
	// Reason then says why.
	Configuration *string `json:"configuration"`
	Reason        string  `json:"reason,omitempty"`
}

// Claims is the claim data of one tool in the results.
type Claims struct {
	Status     string           `json:"status"` // available | unavailable
	Reason     string           `json:"reason,omitempty"`
	Source     *ClaimSource     `json:"source,omitempty"`
	Runs       []ClaimRun       `json:"runs"`
	Languages  []string         `json:"languages,omitempty"`
	Components []ClaimComponent `json:"components,omitempty"`
	Summary    ClaimSummary     `json:"summary"`
}

// ClaimSource identifies the RuleMapX file.
type ClaimSource struct {
	Dataset     string `json:"dataset"`
	Version     string `json:"version"`
	File        string `json:"file"`
	SHA256      string `json:"sha256"`
	Tool        string `json:"tool"`
	ToolVersion string `json:"toolVersion"`
}

// ClaimComponent is the comparison of one add-on of the run with RuleMapX.
type ClaimComponent struct {
	ID       string `json:"id"`
	Measured string `json:"measured,omitempty"`
	Recorded string `json:"recorded,omitempty"`
	Status   string `json:"status"` // match | version-differs | not-installed | not-pinned | not-extracted | gap
}

// ClaimSummary counts the real cases in the tool class's scope.
type ClaimSummary struct {
	ClaimedFound               int  `json:"claimedFound"`
	ClaimedFoundByClaimingRule int  `json:"claimedFoundByClaimingRule"`
	ClaimedNotFound            int  `json:"claimedNotFound"`
	ClaimedNotFoundCVEOnly     *int `json:"claimedNotFoundCVEOnly,omitempty"` // Nuclei only
	FoundOtherClaim            int  `json:"foundOtherClaim"`
	FoundWithoutClaim          int  `json:"foundWithoutClaim"`
	NotClaimedNotFound         int  `json:"notClaimedNotFound"`
	ClaimUnknown               int  `json:"claimUnknown"`
}

// CaseClaim is the claim on one case.
type CaseClaim struct {
	Status string `json:"status"` // claimed | not-claimed | unknown
	// RuleCount counts the rules that ran and claim the primary CWE;
	// CVERuleCount those of them that are CVE or CNVD templates (Nuclei).
	RuleCount    *int   `json:"ruleCount,omitempty"`
	CVERuleCount *int   `json:"cveRuleCount,omitempty"`
	Result       string `json:"result,omitempty"`
	// FoundBy is the strongest claim among all rules that hit the case in
	// the vulnerable variant, further findings included.
	FoundBy string `json:"foundBy,omitempty"`
}

// cveOnly: the primary CWE is claimed by CVE and CNVD templates alone.
func (c *CaseClaim) cveOnly() bool {
	return c.CVERuleCount != nil && *c.CVERuleCount > 0 && *c.CVERuleCount == *c.RuleCount
}

const (
	claimed    = "claimed"
	notClaimed = "not-claimed"

	claimPrimary  = "primary"
	claimAccepted = "accepted"
	claimNone     = "none"
	claimUnknown  = "unknown"
)

// claimRank orders the claims of the rules that hit one case.
var claimRank = map[string]int{"": 0, claimUnknown: 1, claimNone: 2, claimAccepted: 3, claimPrimary: 4}

// The subset of a RuleMapX file (schema 1.x) the scorer reads.
type rmxFile struct {
	SchemaVersion  string      `json:"schemaVersion"`
	DatasetVersion string      `json:"datasetVersion"`
	Tools          []rmxTool   `json:"tools"`
	Records        []rmxRecord `json:"records"`
}

type rmxTool struct {
	Tool           string `json:"tool"`
	ToolVersion    string `json:"toolVersion"`
	Configurations []struct {
		Name string `json:"name"`
		Gaps []struct {
			Component string `json:"component"`
			Code      string `json:"code"`
		} `json:"gaps"`
	} `json:"configurations"`
	Sources []rmxSource `json:"sources"`
}

type rmxSource struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Version string `json:"version"`
	Repo    string `json:"repo"`
	Ref     string `json:"ref"`
}

type rmxRecord struct {
	RuleID         string   `json:"ruleId"`
	Languages      []string `json:"languages"`
	CWE            []int    `json:"cwe"`
	Configurations []struct {
		Name     string `json:"name"`
		Included *bool  `json:"included"`
	} `json:"configurations"`
	Anomalies []struct {
		Code string `json:"code"`
		CWE  int    `json:"cwe"`
	} `json:"anomalies"`
	Source struct {
		Repo string `json:"repo"`
		Ref  string `json:"ref"`
		Path string `json:"path"`
	} `json:"source"`
}

// loadRuleMapX reads the file of exactly this tool version from a directory
// filled by tools/rulemapx-fetch.sh. A version the release does not have is
// no error: the reason says so. Another version is never used instead.
func loadRuleMapX(dir, tool, version string) (f *rmxFile, src *ClaimSource, reason string, err error) {
	sums, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS")) //nolint:gosec // G304: command-line path
	if err != nil {
		return nil, nil, "", fmt.Errorf("RuleMapX: %w (run task rulemapx:fetch)", err)
	}
	name := tool + "-" + version + ".json"
	want := ""
	for sc := bufio.NewScanner(bytes.NewReader(sums)); sc.Scan(); {
		if h, n, ok := strings.Cut(sc.Text(), " "); ok && strings.TrimLeft(n, " *") == name {
			want = h
		}
	}
	if want == "" {
		return nil, nil, "the RuleMapX release has no " + name, nil
	}
	data, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: name is listed in SHA256SUMS
	if err != nil {
		return nil, nil, "", fmt.Errorf("RuleMapX: %w", err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return nil, nil, "", fmt.Errorf("RuleMapX: %s has checksum %s, want %s", name, got, want)
	}
	f = &rmxFile{}
	if err := json.Unmarshal(data, f); err != nil {
		return nil, nil, "", fmt.Errorf("RuleMapX: %s: %w", name, err)
	}
	if !strings.HasPrefix(f.SchemaVersion, "1.") {
		return nil, nil, "", fmt.Errorf("RuleMapX: %s has schemaVersion %s, want 1.x", name, f.SchemaVersion)
	}
	if len(f.Tools) != 1 || f.Tools[0].Tool != tool || f.Tools[0].ToolVersion != version {
		return nil, nil, "", fmt.Errorf("RuleMapX: %s does not describe %s %s alone", name, tool, version)
	}
	return f, &ClaimSource{Dataset: "rulemapx", Version: f.DatasetVersion, File: name, SHA256: want, Tool: tool, ToolVersion: version}, "", nil
}

// claimSet answers claim questions about one tool run.
type claimSet struct {
	out     Claims
	records map[string]*rmxRecord
	// valid: the record describes the code of this run and runs in one of
	// its configurations. doubtful: it may, but that is not established.
	valid, doubtful map[string]bool
	incomplete      bool // a run has no matching configuration
}

// newClaimSet evaluates the RuleMapX data for a run. It returns nil for a
// tool RuleMapX does not cover (no ruleMapX in runs.json).
func newClaimSet(tr *ToolRun, dir string) (*claimSet, error) {
	ref := tr.RuleMapX
	if ref == nil {
		return nil, nil
	}
	if dir == "" {
		return nil, fmt.Errorf("%s: the run names RuleMapX data; -rulemapx is required", tr.Name)
	}
	if ref.ToolVersion != tr.Version && !slices.Contains(slices.Collect(maps.Values(ref.Sources)), tr.Version) {
		return nil, fmt.Errorf("%s: ruleMapX does not name the measured version %s", tr.Name, tr.Version)
	}
	if len(ref.Runs) == 0 {
		return nil, fmt.Errorf("%s: ruleMapX lists no runs", tr.Name)
	}
	f, src, reason, err := loadRuleMapX(dir, ref.Tool, ref.ToolVersion)
	if err != nil {
		return nil, err
	}
	return evalClaims(tr, f, src, reason), nil
}

func evalClaims(tr *ToolRun, f *rmxFile, src *ClaimSource, reason string) *claimSet {
	ref := tr.RuleMapX
	cs := &claimSet{
		out:     Claims{Status: "available", Source: src, Runs: slices.Clone(ref.Runs), Languages: ref.Languages},
		records: map[string]*rmxRecord{}, valid: map[string]bool{}, doubtful: map[string]bool{},
	}
	unavailable := func(reason string) *claimSet {
		cs.out.Status, cs.out.Reason = "unavailable", reason
		return cs
	}
	if f == nil {
		return unavailable(reason)
	}
	for i := range f.Records {
		cs.records[f.Records[i].RuleID] = &f.Records[i]
	}
	tool := &f.Tools[0]
	for name, want := range ref.Sources {
		if !slices.ContainsFunc(tool.Sources, func(s rmxSource) bool { return s.Name == name && s.Version == want }) {
			return unavailable(fmt.Sprintf("%s does not describe %s %s", src.File, name, want))
		}
	}

	// The configurations of the runs. One that RuleMapX does not have is
	// marked, never replaced by the tool's default.
	configs := map[string]bool{}
	gaps := map[string]string{} // component → code
	for i := range cs.out.Runs {
		r := &cs.out.Runs[i]
		if r.Configuration == nil {
			cs.incomplete = true
			if r.Reason == "" {
				r.Reason = "no RuleMapX configuration matches this run"
			}
			continue
		}
		found := false
		for _, c := range tool.Configurations {
			if c.Name != *r.Configuration {
				continue
			}
			found = true
			configs[c.Name] = true
			for _, g := range c.Gaps {
				gaps[g.Component] = g.Code
			}
		}
		if !found {
			r.Reason = src.File + " has no configuration " + *r.Configuration
			r.Configuration = nil
			cs.incomplete = true
		}
	}
	if len(configs) == 0 {
		return unavailable("no RuleMapX configuration matches the run")
	}

	// The add-ons of the run against the recorded ones.
	measured := map[string]string{}
	for _, a := range tr.Addons {
		measured[a.ID] = a.Version
	}
	badRef := map[string]bool{} // repo@ref whose records do not describe the run
	inSources := map[string]bool{}
	for _, s := range tool.Sources {
		if s.Kind != "add-on" {
			continue
		}
		if len(tr.Addons) == 0 {
			return unavailable("the run has no record of its add-ons")
		}
		inSources[s.Name] = true
		c := ClaimComponent{ID: s.Name, Measured: measured[s.Name], Recorded: s.Version, Status: "match"}
		switch code := gaps[s.Name]; {
		case c.Measured == "":
			c.Status = "not-installed"
		case normalVersion(c.Measured) != normalVersion(s.Version):
			c.Status = "version-differs"
		case code != "" && code != "updated-at-runtime":
			c.Status = "gap" // a gap the version comparison does not resolve
		}
		if c.Status != "match" {
			badRef[s.Repo+"@"+s.Ref] = true
		}
		cs.out.Components = append(cs.out.Components, c)
	}
	for _, id := range slices.Sorted(maps.Keys(gaps)) {
		if inSources[id] {
			continue
		}
		c := ClaimComponent{ID: id, Measured: measured[id]}
		switch {
		case gaps[id] == "not-extracted":
			c.Status = "not-extracted" // equal versions do not help: there are no records
		case c.Measured == "" && len(tr.Addons) > 0:
			c.Status = "not-installed"
		case gaps[id] == "version-not-pinned":
			c.Status = "not-pinned"
		default:
			c.Status = "gap"
			for _, s := range tool.Sources {
				if s.Name == id {
					badRef[s.Repo+"@"+s.Ref] = true
				}
			}
		}
		cs.out.Components = append(cs.out.Components, c)
	}

	for id, r := range cs.records {
		runs, maybe := false, false
		for _, c := range r.Configurations {
			if !configs[c.Name] {
				continue
			}
			runs = runs || c.Included != nil && *c.Included
			maybe = maybe || c.Included == nil
		}
		bad := badRef[r.Source.Repo+"@"+r.Source.Ref]
		cs.valid[id] = runs && !bad
		cs.doubtful[id] = !cs.valid[id] && (runs || maybe)
	}
	return cs
}

// normalVersion gives an add-on version the form a running ZAP reports:
// "84" and "v84" are 84.0.0.
func normalVersion(v string) string {
	v = strings.TrimPrefix(v, "v")
	if v != "" && strings.Trim(v, "0123456789") == "" {
		return v + ".0.0"
	}
	return v
}

// supplement returns the CWEs the tool's source gives a rule but the tool
// leaves out of its findings (anomaly cwe-not-emitted), as a rule→CWE map
// for the measured version.
func (cs *claimSet) supplement() map[string][]int {
	out := map[string][]int{}
	for id, r := range cs.records {
		for _, a := range r.Anomalies {
			if a.Code == "cwe-not-emitted" {
				out[id] = append(out[id], a.CWE)
			}
		}
	}
	return out
}

// addSupplement merges the supplement into the run's rule map. A rule that
// both define differently is an error, not a silent choice.
func addSupplement(tr *ToolRun, m map[string][]int) error {
	for rule, cwe := range m {
		if have, ok := tr.RuleCWE[rule]; ok && !slices.Equal(have, cwe) {
			return fmt.Errorf("%s: ruleCWE maps %s to %v, RuleMapX to %v", tr.Name, rule, have, cwe)
		}
		if tr.RuleCWE == nil {
			tr.RuleCWE = map[string][]int{}
		}
		tr.RuleCWE[rule] = cwe
	}
	return nil
}

var alertSuffixRE = regexp.MustCompile(`^([0-9]+)-[0-9]+$`)

// record finds the record of a finding's rule. ZAP's alertRef may add a
// number to the rule ID: 100000-1 is an alert of 100000.
func (cs *claimSet) record(rule string) (string, *rmxRecord) {
	if r := cs.records[rule]; r != nil {
		return rule, r
	}
	if m := alertSuffixRE.FindStringSubmatch(rule); m != nil {
		return m[1], cs.records[m[1]]
	}
	return "", nil
}

// known reports whether there is claim data for a rule in this run.
func (cs *claimSet) known(rule string) bool {
	id, r := cs.record(rule)
	return r != nil && cs.valid[id]
}

// ofRule is the claim of a rule that hit case e.
func (cs *claimSet) ofRule(rule string, e *gt.Entry) string {
	if !cs.known(rule) {
		return claimUnknown
	}
	_, r := cs.record(rule)
	if slices.Contains(r.CWE, e.CWE.Primary) {
		return claimPrimary
	}
	for _, c := range r.CWE {
		if slices.Contains(e.CWE.Accepted, c) {
			return claimAccepted
		}
	}
	return claimNone
}

// fileLanguages names the languages of a source file in RuleMapX's terms.
func fileLanguages(file string) []string {
	switch strings.ToLower(path.Ext(file)) {
	case ".go":
		return []string{"go"}
	case ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs":
		return []string{"javascript", "typescript"}
	}
	return nil
}

// speaks reports whether the rule can apply to the case's code: one of its
// languages was analysed and is the language of a location of the case. A
// JavaScript rule claims nothing about Go code. Request tools have no
// languages.
func (cs *claimSet) speaks(r *rmxRecord, e *gt.Entry) bool {
	if len(cs.out.Languages) == 0 {
		return true
	}
	for _, l := range e.Variants[gt.Vulnerable].Locations {
		for _, lang := range fileLanguages(l.File) {
			if slices.Contains(cs.out.Languages, lang) && slices.Contains(r.Languages, lang) {
				return true
			}
		}
	}
	return false
}

var cveRE = regexp.MustCompile(`(?i)^(CVE|CNVD)-`)

// cveTemplate reports whether a Nuclei template tests for one published
// vulnerability, by its ID or directory. Other templates can be specific to
// one product too.
func cveTemplate(r *rmxRecord) bool {
	p := "/" + r.Source.Path
	return cveRE.MatchString(r.RuleID) || strings.Contains(p, "/cves/") || strings.Contains(p, "/cnvd/")
}

// ofCase decides the claim on a case. foundBy is the strongest claim of the
// rules that hit it ("" when nothing did); measured is false for a trap and
// for a case the tool cannot be measured on.
func (cs *claimSet) ofCase(e *gt.Entry, foundBy string, measured bool) *CaseClaim {
	c := &CaseClaim{Status: claimUnknown}
	if cs.out.Status == "available" {
		rules, cves, doubt := 0, 0, cs.incomplete
		for id, r := range cs.records {
			if !slices.Contains(r.CWE, e.CWE.Primary) || !cs.speaks(r, e) {
				continue
			}
			if cs.valid[id] {
				rules++
				if cveTemplate(r) {
					cves++
				}
			} else if cs.doubtful[id] {
				doubt = true
			}
		}
		if rules == 0 && foundBy == claimPrimary {
			rules = 1 // it reported a file whose language fileLanguages does not know
		}
		if rules > 0 || !doubt {
			c.Status = notClaimed
			if rules > 0 {
				c.Status = claimed
			}
			c.RuleCount = &rules
			if cs.isNuclei() {
				c.CVERuleCount = &cves
			}
		}
	}
	if !measured {
		return c
	}
	c.FoundBy = foundBy
	switch {
	case c.Status == claimUnknown, c.Status == notClaimed && foundBy == claimUnknown:
		c.Result = "claim-unknown"
	case c.Status == claimed && foundBy != "":
		c.Result = "claimed-found"
	case c.Status == claimed:
		c.Result = "claimed-not-found"
	case foundBy == "":
		c.Result = "not-claimed-not-found"
	case foundBy == claimNone:
		c.Result = "found-without-claim"
	default: // the rule claims another accepted CWE
		c.Result = "found-other-claim"
	}
	return c
}

func (cs *claimSet) isNuclei() bool { return cs.out.Source != nil && cs.out.Source.Tool == "nuclei" }

// summarize counts the real, measurable cases in scope.
func (cs *claimSet) summarize(cases []CaseResult) *Claims {
	s := ClaimSummary{}
	cveOnly := 0
	for _, c := range cases {
		if !c.InScope || c.Claim == nil {
			continue
		}
		switch c.Claim.Result {
		case "claimed-found":
			s.ClaimedFound++
			if c.Claim.FoundBy == claimPrimary {
				s.ClaimedFoundByClaimingRule++
			}
		case "claimed-not-found":
			s.ClaimedNotFound++
			if c.Claim.cveOnly() {
				cveOnly++
			}
		case "found-other-claim":
			s.FoundOtherClaim++
		case "found-without-claim":
			s.FoundWithoutClaim++
		case "not-claimed-not-found":
			s.NotClaimedNotFound++
		case "claim-unknown":
			s.ClaimUnknown++
		}
	}
	if cs.isNuclei() {
		s.ClaimedNotFoundCVEOnly = &cveOnly
	}
	out := cs.out
	out.Summary = s
	return &out
}

// warnings lists what makes claims unknown, for stderr and the summary.
func (c *Claims) warnings() []string {
	var w []string
	if c.Status != "available" {
		return append(w, "claims unknown: "+c.Reason)
	}
	for _, r := range c.Runs {
		if r.Configuration == nil {
			w = append(w, "run "+r.Run+": "+r.Reason)
		}
	}
	for _, x := range c.Components {
		switch x.Status {
		case "match", "not-extracted":
		case "not-installed":
			if x.Recorded != "" {
				w = append(w, "add-on "+x.ID+" "+x.Recorded+" is recorded but was not installed")
			}
		case "version-differs":
			w = append(w, "add-on "+x.ID+" ran as "+x.Measured+", recorded is "+x.Recorded)
		default:
			w = append(w, "component "+x.ID+": "+x.Status)
		}
	}
	return w
}

// claimsMarkdown renders the claims next to the measurement.
func claimsMarkdown(r *Results) string {
	var tools []ToolResult
	for _, t := range r.Tools {
		if t.Claims != nil {
			tools = append(tools, t)
		}
	}
	if len(tools) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n## Claimed and measured\n\n")
	b.WriteString("Does a rule that ran claim the case's primary CWE, and did the tool find the case? ")
	b.WriteString("The claims are those of the tool's own source, from [RuleMapX](https://github.com/synt0x-lab/rulemapx). ")
	b.WriteString("They are not part of the score. Counted are the real cases in the tool class's scope. ")
	b.WriteString("These are counts, not rates: the number of claims says how a tool labels its rules, not how good it is.\n\n")
	b.WriteString("| Tool | RuleMapX file | Configuration |\n|---|---|---|\n")
	for _, t := range tools {
		file := "none"
		if s := t.Claims.Source; s != nil {
			file = s.File + " (" + s.Version + ")"
		}
		var runs []string
		for _, x := range t.Claims.Runs {
			conf := "none"
			if x.Configuration != nil {
				conf = "`" + *x.Configuration + "`"
			}
			if len(t.Claims.Runs) > 1 {
				conf = x.Run + ": " + conf
			}
			runs = append(runs, conf)
		}
		conf := strings.Join(runs, ", ")
		if len(t.Claims.Languages) > 0 {
			conf += "; " + strings.Join(t.Claims.Languages, ", ")
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", t.Name, file, conf)
	}
	b.WriteString("\n| Tool | Claimed, found by a claiming rule | Claimed, found by another rule | Claimed, not found | Found, rule claims another accepted CWE | Found without claim | Not claimed, not found | Claim unknown |\n")
	b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, t := range tools {
		s := t.Claims.Summary
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d |\n", t.Name, s.ClaimedFoundByClaimingRule, s.ClaimedFound-s.ClaimedFoundByClaimingRule,
			s.ClaimedNotFound, s.FoundOtherClaim, s.FoundWithoutClaim, s.NotClaimedNotFound, s.ClaimUnknown)
	}

	groups := []struct {
		title string
		in    func(c *CaseClaim) bool
	}{
		{"Claimed, found by a claiming rule", func(c *CaseClaim) bool { return c.Result == "claimed-found" && c.FoundBy == claimPrimary }},
		{"Claimed, found by another rule", func(c *CaseClaim) bool { return c.Result == "claimed-found" && c.FoundBy != claimPrimary }},
		{"Claimed, not found", func(c *CaseClaim) bool { return c.Result == "claimed-not-found" && !c.cveOnly() }},
		{"Claimed by CVE/CNVD templates only, not found", func(c *CaseClaim) bool { return c.Result == "claimed-not-found" && c.cveOnly() }},
		{"Found, rule claims another accepted CWE", func(c *CaseClaim) bool { return c.Result == "found-other-claim" }},
		{"Found without claim", func(c *CaseClaim) bool { return c.Result == "found-without-claim" }},
		{"Claim unknown", func(c *CaseClaim) bool { return c.Result == "claim-unknown" }},
	}
	for _, t := range tools {
		fmt.Fprintf(&b, "\n### %s: claims\n\n", t.Name)
		cveOnly := false
		for _, g := range groups {
			var ids []string
			for _, c := range t.Cases {
				if !c.InScope || c.Claim == nil || !g.in(c.Claim) {
					continue
				}
				id := c.ID
				if n := c.Claim.CVERuleCount; n != nil && *n > 0 {
					id += fmt.Sprintf(" (%d of %d)", *n, *c.Claim.RuleCount)
				}
				ids = append(ids, id)
				cveOnly = cveOnly || c.Claim.Result == "claimed-not-found" && c.Claim.cveOnly()
			}
			if len(ids) > 0 {
				fmt.Fprintf(&b, "- %s: %s.\n", g.title, strings.Join(ids, ", "))
			}
		}
		if cveOnly {
			b.WriteString("\nA CVE or CNVD template tests one published vulnerability of one product. Cases claimed only by such templates are **not a general promise** to find the weakness in another application. ")
		} else if t.Claims.Summary.ClaimedNotFoundCVEOnly != nil {
			b.WriteString("\nA CVE or CNVD template tests one published vulnerability of one product. ")
		}
		if t.Claims.Summary.ClaimedNotFoundCVEOnly != nil {
			b.WriteString("In parentheses: how many of the templates that claim the CWE are CVE or CNVD templates. This uses the template's ID or directory only; other templates can be specific to one product too.\n")
		}
		var missing []string
		for _, x := range t.Claims.Components {
			if x.Status == "not-extracted" {
				missing = append(missing, x.ID)
			}
		}
		if len(missing) > 0 {
			fmt.Fprintf(&b, "\nRuleMapX has no data on the alerts of %s. A finding of theirs has an unknown claim, and \"not claimed\" speaks of the recorded rules only.\n", strings.Join(missing, ", "))
		}
		for _, w := range t.Claims.warnings() {
			fmt.Fprintf(&b, "\n**Note:** %s.\n", w)
		}
	}
	return b.String()
}

// strongest returns the claim that ranks higher.
func strongest(a, b string) string {
	if claimRank[b] > claimRank[a] {
		return b
	}
	return a
}
