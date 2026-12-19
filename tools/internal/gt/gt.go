// Package gt defines the case metadata (case.yaml) and the released ground
// truth format (groundtruth.json) shared by gbx-export and gbx-score.
package gt

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// SchemaVersion is the version of groundtruth.json and of the site package.
// It changes whenever a field is added, removed or changes meaning.
const SchemaVersion = 1

// Variant names.
const (
	Vulnerable = "vulnerable"
	Secure     = "secure"
)

// Variants lists the variants in their canonical order.
var Variants = []string{Vulnerable, Secure}

// Case is the author form of a case (cases/<id>/case.yaml).
type Case struct {
	ID           string   `yaml:"id" json:"id"`
	Title        string   `yaml:"title" json:"title"`
	Summary      string   `yaml:"summary" json:"summary"`
	Status       string   `yaml:"status" json:"status"`
	RetiredIn    string   `yaml:"retiredIn,omitempty" json:"retiredIn,omitempty"`
	Trap         bool     `yaml:"trap" json:"trap"`
	OWASP        []string `yaml:"owasp" json:"owasp"`
	CWE          CWE      `yaml:"cwe" json:"cwe"`
	ASVS         []string `yaml:"asvs" json:"asvs"`
	Difficulty   string   `yaml:"difficulty" json:"difficulty"`
	DetectableBy []string `yaml:"detectable_by" json:"detectableBy"`
	// Lures lists the tool classes a trap is built to mislead; a trap is
	// scored only for tools of these classes. Real cases have none.
	Lures     []string  `yaml:"lures,omitempty" json:"lures,omitempty"`
	Locations Locations `yaml:"locations" json:"-"`
	// FixFiles lists exported files that the fix changes although they
	// hold no location of the case (e.g. the client a sink calls). They
	// only extend the site's fix diff; they are not scored.
	FixFiles []string `yaml:"fix_files,omitempty" json:"-"`
	HTTP     *HTTP    `yaml:"http,omitempty" json:"http,omitempty"`
	Links    Links    `yaml:"links" json:"links"`
	Hints    Hints    `yaml:"hints" json:"hints"`
}

// Hints are the three practice-mode hint levels, from vague to the full
// solution. Plain text, one or two sentences each.
type Hints struct {
	Vague    string `yaml:"vague" json:"vague"`
	Concrete string `yaml:"concrete" json:"concrete"`
	Solution string `yaml:"solution" json:"solution"`
}

// CWE holds the primary CWE and every CWE the scorer accepts as a match.
type CWE struct {
	Primary  int   `yaml:"primary" json:"primary"`
	Accepted []int `yaml:"accepted" json:"accepted"`
}

// Locations names the markers of a case.
type Locations struct {
	Source *Marker  `yaml:"source,omitempty"`
	Sink   Marker   `yaml:"sink"`
	Hops   []Marker `yaml:"hops,omitempty"`
}

// Marker references a gbx marker comment: "<case id> <role>".
type Marker struct {
	Marker string `yaml:"marker"`
}

// HTTP gives the request coordinates a DAST tool would report.
type HTTP struct {
	Method string `yaml:"method" json:"method"`
	Path   string `yaml:"path" json:"path"`
	Param  *Param `yaml:"param,omitempty" json:"param,omitempty"`
}

// Param is the attacked request parameter.
type Param struct {
	In   string `yaml:"in" json:"in"`
	Name string `yaml:"name" json:"name"`
}

// Links point at synt0x.com entities; IDs come from the site's data files,
// in the site's spelling: checklist items upper case (JWT-07), concepts and
// articles as lowercase slugs.
type Links struct {
	Checks   []string `yaml:"checks" json:"checks"`
	Concepts []string `yaml:"concepts" json:"concepts"`
	Articles []string `yaml:"articles" json:"articles"`
}

// Role is the role of a location in a case.
type Role struct {
	Role   string // source, sink, hop1, hop2, ...
	Marker string // "<case id> <role>"
}

// Roles returns the declared locations in a stable order: source, hops, sink.
func (c *Case) Roles() []Role {
	var r []Role
	if c.Locations.Source != nil {
		r = append(r, Role{"source", c.Locations.Source.Marker})
	}
	for i, h := range c.Locations.Hops {
		r = append(r, Role{fmt.Sprintf("hop%d", i+1), h.Marker})
	}
	return append(r, Role{"sink", c.Locations.Sink.Marker})
}

var (
	idRE    = regexp.MustCompile(`^VA-[A-Z]+-[0-9]{2,}$`)
	owaspRE = regexp.MustCompile(`^A(0[1-9]|10):2025$`)
	asvsRE  = regexp.MustCompile(`^v5\.0\.0-[0-9]+\.[0-9]+\.[0-9]+$`)
	slugRE  = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	checkRE = regexp.MustCompile(`^[A-Z][A-Z0-9]*-[0-9]{2,}$`)
)

var detectors = []string{"sast", "dast", "sca", "secret", "iac", "ci", "manual"}

// ToolClasses are the scanner classes a tool run belongs to (every detector
// except manual review).
var ToolClasses = []string{"sast", "dast", "sca", "secret", "iac", "ci"}

// LoadCase reads and validates a case.yaml. Unknown fields are errors.
func LoadCase(path string) (*Case, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: author-tree path chosen by the exporter
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Case
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Validate checks the field values of a case.
func (c *Case) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if !idRE.MatchString(c.ID) {
		add("id %q is not VA-<CLASS>-<nn>", c.ID)
	}
	if c.Title == "" || c.Summary == "" {
		add("title and summary are required")
	}
	switch c.Status {
	case "v1", "pool":
	case "retired":
		if c.RetiredIn == "" {
			add("retired case needs retiredIn")
		}
	default:
		add("status %q is not v1, pool or retired", c.Status)
	}
	if len(c.OWASP) == 0 {
		add("owasp is required")
	}
	for _, o := range c.OWASP {
		if !owaspRE.MatchString(o) {
			add("owasp %q is not Ann:2025", o)
		}
	}
	if c.CWE.Primary <= 0 || !slices.Contains(c.CWE.Accepted, c.CWE.Primary) {
		add("cwe.primary must be set and listed in cwe.accepted")
	}
	for _, a := range c.ASVS {
		if !asvsRE.MatchString(a) {
			add("asvs %q is not v5.0.0-<chapter>.<section>.<requirement>", a)
		}
	}
	if !slices.Contains([]string{"easy", "medium", "hard"}, c.Difficulty) {
		add("difficulty %q is not easy, medium or hard", c.Difficulty)
	}
	if c.HTTP != nil && c.HTTP.Param != nil && !slices.Contains([]string{"query", "path", "header", "cookie", "body"}, c.HTTP.Param.In) {
		add("http.param.in %q is not query, path, header, cookie or body", c.HTTP.Param.In)
	}
	if c.Trap && len(c.DetectableBy) > 0 {
		add("a trap has no detectable_by")
	}
	if !c.Trap && len(c.DetectableBy) == 0 {
		add("detectable_by is required")
	}
	for _, d := range c.DetectableBy {
		if !slices.Contains(detectors, d) {
			add("detectable_by %q is unknown", d)
		}
	}
	if c.Trap && len(c.Lures) == 0 {
		add("a trap needs lures")
	}
	if !c.Trap && len(c.Lures) > 0 {
		add("only a trap has lures")
	}
	for _, l := range c.Lures {
		if !slices.Contains(ToolClasses, l) {
			add("lures %q is not a tool class", l)
		}
	}
	if c.Trap && len(c.FixFiles) > 0 {
		add("a trap has no fix_files")
	}
	for i, f := range c.FixFiles {
		if f == "" || path.IsAbs(f) || path.Clean(f) != f || f == ".." || strings.HasPrefix(f, "../") {
			add("fix_files %q is not a clean relative path of the exported tree", f)
		}
		if slices.Contains(c.FixFiles[:i], f) {
			add("fix_files %q is listed twice", f)
		}
	}
	for _, r := range c.Roles() {
		if r.Marker != c.ID+" "+r.Role {
			add("marker %q of %s must be %q", r.Marker, r.Role, c.ID+" "+r.Role)
		}
	}
	if strings.TrimSpace(c.Hints.Vague) == "" || strings.TrimSpace(c.Hints.Concrete) == "" || strings.TrimSpace(c.Hints.Solution) == "" {
		add("hints.vague, hints.concrete and hints.solution are required")
	}
	for _, l := range c.Links.Checks {
		if !checkRE.MatchString(l) {
			add("check link %q is not a checklist item ID like JWT-07", l)
		}
	}
	for _, l := range slices.Concat(c.Links.Concepts, c.Links.Articles) {
		if !slugRE.MatchString(l) {
			add("link %q is not a lowercase slug", l)
		}
	}
	return errors.Join(errs...)
}

// Class returns the class part of a case ID ("SQLI" for "VA-SQLI-01").
func (c *Case) Class() string {
	b := c.ID[len("VA-"):]
	return b[:bytes.LastIndexByte([]byte(b), '-')]
}

// GroundTruth is the released groundtruth.json.
type GroundTruth struct {
	SchemaVersion int     `json:"schemaVersion"`
	Version       string  `json:"version"`
	Commit        string  `json:"commit"`
	Cases         []Entry `json:"cases"`
}

// Entry is one case in the ground truth, with locations per variant.
type Entry struct {
	ID           string               `json:"id"`
	Title        string               `json:"title"`
	Status       string               `json:"status"`
	Trap         bool                 `json:"trap"`
	OWASP        []string             `json:"owasp"`
	CWE          CWE                  `json:"cwe"`
	Difficulty   string               `json:"difficulty"`
	DetectableBy []string             `json:"detectableBy"`
	Lures        []string             `json:"lures,omitempty"`
	HTTP         *HTTP                `json:"http,omitempty"`
	Variants     map[string]VariantGT `json:"variants"`
}

// InScope reports whether the case is scored for a tool of the given class:
// a real case its detectableBy names, or a trap that lures that class. An
// empty class (a tool of unknown class) scores every case.
func (e *Entry) InScope(class string) bool {
	if class == "" {
		return true
	}
	if e.Trap {
		return slices.Contains(e.Lures, class)
	}
	return slices.Contains(e.DetectableBy, class)
}

// VariantGT is the ground truth of a case in one variant.
type VariantGT struct {
	// Real is true if the case is an actual weakness in this variant: a
	// real case in the vulnerable build. Fixed cases and traps are false.
	Real      bool       `json:"real"`
	Locations []Location `json:"locations"`
}

// Location is a resolved marker: a file of the exported tree and a line,
// or, with Commit, a file of an earlier commit of the tree's Git history.
type Location struct {
	Role   string `json:"role"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Commit string `json:"commit,omitempty"`
	// Module is the module path required on this line, set when the
	// location is a requirement in go.mod. Dependency findings name the
	// module rather than the line.
	Module string `json:"module,omitempty"`
}
