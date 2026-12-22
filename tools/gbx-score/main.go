// Command gbx-score scores scanner SARIF output against the gobreakx ground
// truth (MATCH-POLICY.md).
//
//	gbx-score -gt groundtruth.json -runs runs.json -rulemapx ../.tools/rulemapx -out results.json -md results.md
//
// runs.json is written by gbx-bench: per tool its version, digest, command
// line, run time and one SARIF file per variant.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/tarx"
)

// Runs is runs.json, the record of one measurement.
type Runs struct {
	Version string    `json:"version"`
	Commit  string    `json:"commit"`
	Date    string    `json:"date"`
	Tools   []ToolRun `json:"tools"`
}

// ToolRun records how one tool was run on both variants.
type ToolRun struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Class is the tool class (sast, dast, sca, secret, iac, ci). A tool
	// is scored on the cases in its class's scope (MATCH-POLICY.md); an
	// empty class scores every case.
	Class string `json:"class,omitempty"`
	// Format of the reports: "sarif" (default, source findings),
	// "zap-json" or "nuclei-jsonl" (request findings of a DAST tool),
	// "trufflehog-jsonl" or "actionlint-json".
	Format string `json:"format,omitempty"`
	// RuleCWE maps rule IDs of a tool that reports no CWEs to the CWEs the
	// rule describes. It is reviewed per tool, never per case.
	RuleCWE map[string][]int `json:"ruleCWE,omitempty"`
	// DefaultCWE is given to a finding with no CWE and no RuleCWE entry
	// when the tool's class implies one (secret scanners: CWE-798;
	// dependency scanners: CWE-1395).
	DefaultCWE []int `json:"defaultCWE,omitempty"`
	// MinLevel drops SARIF results below this level ("note", "warning",
	// "error") when the tool marks what it does not consider a finding
	// by level (govulncheck: "error" means a vulnerable symbol is called).
	MinLevel string `json:"minLevel,omitempty"`
	// Addons are the add-ons of the scanning instance of a tool built from
	// add-ons (ZAP: read from its API by tools/zap-hooks.py), so the rule
	// versions behind the findings are known. Copied to the results as is.
	Addons []Addon `json:"addons,omitempty"`
	// RuleMapX names the claim data that describes this run; absent for a
	// tool RuleMapX does not cover.
	RuleMapX *ClaimRef          `json:"ruleMapX,omitempty"`
	Digest   string             `json:"digest"`
	Image    string             `json:"image,omitempty"`
	Config   string             `json:"config,omitempty"`
	Command  string             `json:"command"`
	ScanRoot string             `json:"scanRoot"`
	Seconds  map[string]float64 `json:"durationSeconds"`
	SARIF    map[string]string  `json:"sarif"` // report file per variant, whatever the format
	claims   *claimSet
}

func main() {
	gtPath := flag.String("gt", "", "groundtruth.json or the groundtruth .tar.gz")
	runsPath := flag.String("runs", "", "runs.json written by gbx-bench or bench-dast.sh; several, comma-separated, are scored into one result")
	out := flag.String("out", "", "results JSON output")
	md := flag.String("md", "", "Markdown output (optional)")
	noise := flag.String("noise", "", "known-noise.yaml: reviewed unclassified findings (optional)")
	rulemapx := flag.String("rulemapx", "", "directory of the RuleMapX release files (task rulemapx:fetch); required if a run names RuleMapX data")
	flag.Parse()
	if *gtPath == "" || *runsPath == "" || *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*gtPath, *runsPath, *out, *md, *noise, *rulemapx); err != nil {
		fmt.Fprintln(os.Stderr, "gbx-score:", err)
		os.Exit(1)
	}
}

func run(gtPath, runsPath, out, md, noisePath, rulemapx string) error {
	noise, err := loadNoise(noisePath)
	if err != nil {
		return err
	}
	var g gt.GroundTruth
	if strings.HasSuffix(gtPath, ".tar.gz") {
		data, err := tarx.ReadFile(gtPath, "groundtruth.json")
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &g); err != nil {
			return fmt.Errorf("%s: %w", gtPath, err)
		}
	} else if err := readJSON(gtPath, &g); err != nil {
		return err
	}
	if g.SchemaVersion != gt.SchemaVersion {
		return fmt.Errorf("%s: schemaVersion %d, want %d", gtPath, g.SchemaVersion, gt.SchemaVersion)
	}
	var (
		runs  Runs
		bases []string // report directory of each tool run
	)
	for i, rp := range strings.Split(runsPath, ",") {
		var r Runs
		if err := readJSON(rp, &r); err != nil {
			return err
		}
		if r.Version != g.Version {
			return fmt.Errorf("%s measured %s, ground truth is %s", rp, r.Version, g.Version)
		}
		if i == 0 {
			runs.Version, runs.Commit, runs.Date = r.Version, r.Commit, r.Date
		} else if r.Date > runs.Date {
			runs.Date = r.Date
		}
		for range r.Tools {
			bases = append(bases, filepath.Dir(rp))
		}
		runs.Tools = append(runs.Tools, r.Tools...)
	}
	res := Results{
		SchemaVersion: gt.SchemaVersion,
		Gobreakx:      Release{Version: g.Version, Commit: g.Commit},
		Date:          runs.Date,
		MatchPolicy:   "cases in the tool class's scope; source tools: file of a source, hop or sink and start line within ±2 lines (dependency findings: the go.mod module); request tools: request path, method and parameter of the case; and a CWE in the case's accepted list; one hit per case",
		Tools:         []ToolResult{},
	}
	for i, tr := range runs.Tools {
		base := bases[i]
		if tr.claims, err = newClaimSet(&tr, rulemapx); err != nil {
			return err
		}
		if tr.claims != nil {
			if err := addSupplement(&tr, tr.claims.supplement()); err != nil {
				return err
			}
			for _, w := range tr.claims.out.warnings() {
				fmt.Fprintf(os.Stderr, "gbx-score: %s: %s\n", tr.Name, w)
			}
		}
		findings := map[string][]finding{}
		for _, v := range gt.Variants {
			p, ok := tr.SARIF[v]
			if !ok {
				return fmt.Errorf("%s: no SARIF for the %s variant", tr.Name, v)
			}
			if !filepath.IsAbs(p) {
				p = filepath.Join(base, p)
			}
			f, err := readReport(tr.Format, p, tr.ScanRoot)
			if err != nil {
				return fmt.Errorf("%s: %w", tr.Name, err)
			}
			f = atLeast(f, tr.MinLevel)
			findings[v] = f
		}
		tres := score(&g, tr, findings)
		markNoise(&tres, noise)
		res.Tools = append(res.Tools, tres)
	}
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, append(data, '\n'), 0o644); err != nil { //nolint:gosec // G306: published result
		return err
	}
	if md != "" {
		return os.WriteFile(md, []byte(markdown(&res)), 0o644) //nolint:gosec // G306: published result
	}
	return nil
}

var levels = map[string]int{"none": 0, "note": 1, "warning": 2, "error": 3}

// atLeast keeps the findings of at least level min; a finding without a
// level is a SARIF "warning".
func atLeast(fs []finding, minLevel string) []finding {
	if minLevel == "" {
		return fs
	}
	out := fs[:0]
	for _, f := range fs {
		l := f.level
		if l == "" {
			l = "warning"
		}
		if levels[l] >= levels[minLevel] {
			out = append(out, f)
		}
	}
	return out
}

func readJSON(p string, v any) error {
	data, err := os.ReadFile(p) //nolint:gosec // G304: command-line path
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	return nil
}
