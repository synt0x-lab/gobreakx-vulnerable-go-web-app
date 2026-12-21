// Command gbx-bench runs pinned scanners on the released source tarballs and
// records what ran: tool, version,
// digest, command line, run time and one SARIF file per variant.
//
//	gbx-bench -repo .. -release ../dist/release -version dev -out ../bench/out -tools gosec,opengrep
//
// Scanners are Go tools built from the tools module (gosec, govulncheck),
// pinned downloads (Opengrep, CodeQL) or pinned container images (the
// rest, see container.go). Use -tools all for the full first round.
//
// Each variant is extracted in turn to the same neutral directory
// ($TMPDIR/gbx-scan/gobreakx-<ver>), so no path in a report names the variant.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/tarx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/toolfetch"
)

type runs struct {
	Version string    `json:"version"`
	Commit  string    `json:"commit"`
	Date    string    `json:"date"`
	Tools   []toolRun `json:"tools"`
}

type toolRun struct {
	Name       string             `json:"name"`
	Class      string             `json:"class"`
	Version    string             `json:"version"`
	Digest     string             `json:"digest"`
	Image      string             `json:"image,omitempty"`
	Format     string             `json:"format,omitempty"`
	Config     string             `json:"config,omitempty"`
	Command    string             `json:"command"`
	ScanRoot   string             `json:"scanRoot"`
	RuleCWE    map[string][]int   `json:"ruleCWE,omitempty"`
	DefaultCWE []int              `json:"defaultCWE,omitempty"`
	MinLevel   string             `json:"minLevel,omitempty"`
	Seconds    map[string]float64 `json:"durationSeconds"`
	SARIF      map[string]string  `json:"sarif"`
	// stage prepares the work directory after the tree is extracted.
	stage func(work string) error
	// history: the vulnerable variant is scanned with its Git history.
	history bool
}

// scanner prepares a tool and returns how to run one job.
type scanner struct {
	prepare func(repo, cache string) (*toolRun, func(j job) error, error)
}

// hostRun runs a scanner binary on the host in the scan root.
func hostRun(argv []string, env ...string) error {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G204: pinned scanner binaries
	cmd.Stdout, cmd.Stderr = io.Discard, os.Stderr
	cmd.Env = append(os.Environ(), env...)
	return cmd.Run()
}

// goTool builds a scanner pinned in the tools module and returns its path,
// version and go.sum hash.
func goTool(repo, cache, pkg, module string) (bin, version, sum string, err error) {
	bin = filepath.Join(cache, filepath.Base(pkg))
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, pkg) //nolint:gosec // G204: fixed package
	build.Dir = filepath.Join(repo, "tools")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		return "", "", "", fmt.Errorf("building %s: %w", pkg, err)
	}
	out, err := exec.CommandContext(ctx, "go", "list", "-C", filepath.Join(repo, "tools"), "-m", "-json", module).Output() //nolint:gosec // G204: fixed program
	if err != nil {
		return "", "", "", err
	}
	var mod struct{ Version, Sum string }
	if err := json.Unmarshal(out, &mod); err != nil {
		return "", "", "", err
	}
	return bin, strings.TrimPrefix(mod.Version, "v"), mod.Sum, nil
}

// ctx is the context of every command the runner starts.
var ctx = context.Background()

// gosecCWE holds rule→CWE supplements per gosec version. gosec 2.30.0 maps
// these rules in ruleToCWE (issue/issue.go), but its CWE list (cwe/data.go)
// lacks the three IDs, so its reports carry no CWE for them. The values are
// gosec's own. A version without an entry gets no supplement: check its two
// tables when the pin changes.
//
// Temporary: once the RuleMapX dataset is read in, it is the source of this
// supplement (the CWE its source claims, with the cwe-not-emitted flag).
// The scorer's test (TestRuleCWESupplement) stays.
var gosecCWE = map[string]map[string][]int{
	"2.30.0": {
		"G116": {838}, // Trojan Source: bidirectional control characters
		"G121": {346}, // overbroad CrossOriginProtection bypass patterns
		"G710": {601}, // open redirect (CodeQL go/unvalidated-url-redirection: CWE-601)
	},
}

var scanners = map[string]scanner{
	"gosec": {prepare: func(repo, cache string) (*toolRun, func(job) error, error) {
		bin, version, sum, err := goTool(repo, cache, "github.com/securego/gosec/v2/cmd/gosec", "github.com/securego/gosec/v2")
		if err != nil {
			return nil, nil, err
		}
		tr := &toolRun{
			Name: "gosec", Class: "sast", Version: version, Digest: sum, Config: "default rules",
			Command: "gosec -fmt sarif -out <sarif> -no-fail -quiet ./...",
			RuleCWE: gosecCWE[version],
		}
		return tr, func(j job) error {
			return hostRun([]string{bin, "-fmt", "sarif", "-out", j.report, "-no-fail", "-quiet", "./..."})
		}, nil
	}},
	"govulncheck": {prepare: func(repo, cache string) (*toolRun, func(job) error, error) {
		bin, version, sum, err := goTool(repo, cache, "golang.org/x/vuln/cmd/govulncheck", "golang.org/x/vuln")
		if err != nil {
			return nil, nil, err
		}
		// One snapshot of the Go vulnerability database for both variants.
		db := filepath.Join(cache, "bench-govulncheck")
		if err := os.RemoveAll(db); err != nil {
			return nil, nil, err
		}
		if err := os.MkdirAll(db, 0o750); err != nil {
			return nil, nil, err
		}
		dbSum, err := fetchFile("https://vuln.go.dev/vulndb.zip", filepath.Join(db, "vulndb.zip"))
		if err != nil {
			return nil, nil, err
		}
		if err := unzip(filepath.Join(db, "vulndb.zip"), filepath.Join(db, "db")); err != nil {
			return nil, nil, err
		}
		modified, _ := os.ReadFile(filepath.Join(db, "db", "index", "db.json")) //nolint:gosec // G304: cache path
		var meta struct {
			Modified string `json:"modified"`
		}
		_ = json.Unmarshal(modified, &meta)
		// Level error: a vulnerable symbol is called. govulncheck reports
		// imported or required-only advisories as informational ("your code
		// doesn't appear to call"), at levels warning and note.
		tr := &toolRun{
			Name: "govulncheck", Class: "sca", Version: version, Digest: sum, DefaultCWE: dependencyCWE, MinLevel: "error",
			Config:  fmt.Sprintf("vuln.go.dev snapshot modified %s (vulndb.zip sha256:%s), symbol scan level", meta.Modified, dbSum),
			Command: "govulncheck -db file://<snapshot> -format sarif ./...",
		}
		return tr, func(j job) error {
			f, err := os.Create(j.report) //nolint:gosec // G304: output path
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			cmd := exec.CommandContext(ctx, bin, "-db", "file://"+filepath.Join(db, "db"), "-format", "sarif", "./...") //nolint:gosec // G204: pinned scanner
			cmd.Stdout, cmd.Stderr = f, os.Stderr
			cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local")
			return cmd.Run()
		}, nil
	}},
	"opengrep": {prepare: func(_, cache string) (*toolRun, func(job) error, error) {
		bin, sum, err := toolfetch.Fetch(cache, "opengrep")
		if err != nil {
			return nil, nil, err
		}
		rules, rulesSum, err := toolfetch.Fetch(cache, "opengrep-rules")
		if err != nil {
			return nil, nil, err
		}
		pin := toolfetch.Pins["opengrep-rules"]
		tr := &toolRun{
			Name: "opengrep", Class: "sast", Version: toolfetch.Pins["opengrep"].Version, Digest: "sha256:" + sum,
			Config:  fmt.Sprintf("opengrep/opengrep-rules@%s go/ (archive sha256:%s)", pin.Version, rulesSum),
			Command: "opengrep scan --config <opengrep-rules>/go --sarif-output=<sarif> --quiet .",
		}
		tr.stage = func(work string) error {
			// Opengrep prefixes rule IDs with the rule path relative to the
			// working directory; a copy next to the scan root keeps local
			// paths out of the published results.
			return os.CopyFS(filepath.Join(work, "opengrep-rules"), os.DirFS(rules))
		}
		return tr, func(j job) error {
			return hostRun([]string{bin, "scan", "--config", "../opengrep-rules/go", "--sarif-output=" + j.report, "--quiet", "."})
		}, nil
	}},
	"codeql": {prepare: prepareCodeQL},
}

func init() {
	for _, c := range containerTools {
		scanners[c.name] = c.scanner()
	}
}

// allTools is the full first-round set (04-ground-truth plan, section 4),
// in the order of the results table.
var allTools = []string{
	"gosec", "opengrep", "semgrep", "codeql", "govulncheck", "osv-scanner", "trivy-fs",
	"gitleaks", "trufflehog", "trivy-config", "hadolint", "checkov", "zizmor", "actionlint",
}

func main() {
	repo := flag.String("repo", ".", "author repository (for the tools module and the .tools cache)")
	release := flag.String("release", "dist/release", "directory of the release tarballs")
	version := flag.String("version", "dev", "release version to measure")
	out := flag.String("out", "bench/out", "output directory")
	tools := flag.String("tools", "gosec,opengrep", "comma-separated scanners, or \"all\"")
	flag.Parse()
	list := strings.Split(*tools, ",")
	if *tools == "all" {
		list = allTools
	}
	if err := run(*repo, *release, *version, *out, list); err != nil {
		fmt.Fprintln(os.Stderr, "gbx-bench:", err)
		os.Exit(1)
	}
}

// inDir runs f with the working directory set to dir.
func inDir(dir string, f func() error) error {
	prev, err := os.Getwd()
	if err != nil {
		return err
	}
	if err := os.Chdir(dir); err != nil {
		return err
	}
	defer func() { _ = os.Chdir(prev) }()
	return f()
}

func run(repo, release, version, out string, tools []string) error {
	repo, err := filepath.Abs(repo)
	if err != nil {
		return err
	}
	out, err = filepath.Abs(out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	cache := filepath.Join(repo, ".tools")
	gtJSON, err := tarx.ReadFile(filepath.Join(release, "gobreakx-"+version+"-groundtruth.tar.gz"), "groundtruth.json")
	if err != nil {
		return err
	}
	var g gt.GroundTruth
	if err := json.Unmarshal(gtJSON, &g); err != nil {
		return err
	}
	r := runs{Version: version, Commit: g.Commit, Date: time.Now().UTC().Format(time.DateOnly)}
	// The scan directory is outside the repository, so no .gitignore of the
	// author tree applies, and its path names neither the variant nor gobreakx's
	// own tooling.
	work := filepath.Join(os.TempDir(), "gbx-scan")
	scanRoot := filepath.Join(work, "gobreakx-"+version)
	for _, name := range tools {
		s, ok := scanners[name]
		if !ok {
			return fmt.Errorf("unknown scanner %q", name)
		}
		tr, runJob, err := s.prepare(repo, cache)
		if err != nil {
			return err
		}
		tr.ScanRoot, tr.Seconds, tr.SARIF = scanRoot, map[string]float64{}, map[string]string{}
		for _, v := range gt.Variants {
			if err := os.RemoveAll(work); err != nil {
				return err
			}
			src := "-src.tar.gz"
			if tr.history && v == gt.Vulnerable {
				src = "-src.git.tar.gz"
			}
			if err := tarx.Extract(filepath.Join(release, "gobreakx-"+version+"-"+v+src), work); err != nil {
				return err
			}
			if tr.stage != nil {
				if err := tr.stage(work); err != nil {
					return err
				}
			}
			ext := ".sarif"
			if tr.Format != "" && tr.Format != "sarif" {
				ext = ".json"
			}
			report := filepath.Join(out, name+"-"+v+ext)
			_ = os.Remove(report)
			start := time.Now()
			fmt.Fprintf(os.Stderr, "gbx-bench: %s on the %s tree\n", name, v)
			if err := inDir(scanRoot, func() error {
				return runJob(job{variant: v, scanRoot: scanRoot, report: report, cache: filepath.Join(cache, "bench-"+name)})
			}); err != nil {
				return fmt.Errorf("%s (%s): %w", name, v, err)
			}
			tr.Seconds[v] = math.Round(time.Since(start).Seconds()*100) / 100
			tr.SARIF[v] = filepath.Base(report)
		}
		r.Tools = append(r.Tools, *tr)
	}
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "runs.json"), buf.Bytes(), 0o644) //nolint:gosec // G306: published record
}
