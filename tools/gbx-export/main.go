// Command gbx-export turns the author tree into the two scan trees
// (vulnerable, secure), the ground truth and the site package.
//
//	go run ./gbx-export -root .. -out ../dist -version dev
//
// Output:
//
//	<out>/export/vulnerable/, <out>/export/secure/   exported trees
//	<out>/release/gobreakx-<ver>-vulnerable-src.tar.gz
//	<out>/release/gobreakx-<ver>-vulnerable-src.git.tar.gz  (with its Git history)
//	<out>/release/gobreakx-<ver>-secure-src.tar.gz
//	<out>/release/gobreakx-<ver>-groundtruth.tar.gz
//	<out>/release/gobreakx-<ver>-site.tar.gz
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

// config is export.yaml in the author tree.
type config struct {
	// Include lists the exported paths (files or directories).
	Include []string `yaml:"include"`
	// Exclude lists path prefixes that are never exported.
	Exclude []string `yaml:"exclude"`
	// BeyondCases are exported files that differ between the trees and
	// belong to no case; no fix diff shows them.
	BeyondCases []string `yaml:"beyondCases"`
	// Readme is the neutral README of the exported trees.
	Readme string `yaml:"readme"`
	// MatchPolicy is the MATCH-POLICY.md shipped with the ground truth.
	MatchPolicy string `yaml:"matchPolicy"`
	// History is the spec of the vulnerable tree's Git history; empty for
	// none.
	History string `yaml:"history"`
	// RequireCoverage makes an export fail unless the v1 cases meet the
	// release conditions of the catalogue (checkCoverage).
	RequireCoverage bool `yaml:"requireCoverage"`
}

func (c *config) excluded(rel string) bool {
	for _, e := range c.Exclude {
		if rel == e || strings.HasPrefix(rel, e+"/") {
			return true
		}
	}
	return false
}

func main() {
	root := flag.String("root", ".", "author tree")
	out := flag.String("out", "dist", "output directory")
	version := flag.String("version", "dev", "release version")
	practice := flag.String("practice", "", "also write the practice mode's case catalogue to this file")
	flag.Parse()
	if err := run(*root, *out, *version, *practice); err != nil {
		fmt.Fprintln(os.Stderr, "gbx-export:", err)
		os.Exit(1)
	}
}

// result is everything an export produces, before it is written.
type result struct {
	version string
	commit  string
	mtime   time.Time
	trees   map[string]*tree
	gt      *gt.GroundTruth
	cases   []*caseDir
	// matchPolicy is MATCH-POLICY.md, shipped with the ground truth.
	matchPolicy []byte
	// git is the vulnerable tree's .git directory, if it has a history.
	git map[string]*file
}

func run(root, out, version, practice string) error {
	r, err := export(root, version)
	if err != nil {
		return err
	}
	if practice != "" {
		if err := r.writePracticeCatalog(practice); err != nil {
			return err
		}
	}
	return r.write(out)
}

func export(root, version string) (*result, error) {
	cfgData, err := os.ReadFile(filepath.Join(root, "export.yaml")) //nolint:gosec // G304: author-tree path
	if err != nil {
		return nil, err
	}
	var cfg config
	dec := yaml.NewDecoder(bytes.NewReader(cfgData))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("export.yaml: %w", err)
	}
	modulePath, err := readModulePath(filepath.Join(root, "go.mod"))
	if err != nil {
		return nil, err
	}
	cases, err := loadCases(root)
	if err != nil {
		return nil, err
	}
	r := &result{version: version, trees: map[string]*tree{}, cases: cases}
	r.commit, r.mtime = commitInfo(root)
	for _, v := range gt.Variants {
		t, err := buildTree(root, &cfg, v)
		if err != nil {
			return nil, err
		}
		r.trees[v] = t
	}
	var problems []string
	for _, v := range gt.Variants {
		problems = append(problems, checkLeaks(r.trees[v], modulePath)...)
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("leak check failed (%d):\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
	if cfg.History != "" {
		r.git, err = buildHistory(root, cfg.History, r.trees[gt.Vulnerable], modulePath)
		if err != nil {
			return nil, err
		}
	}
	r.gt, err = groundTruth(r, cases)
	if err != nil {
		return nil, err
	}
	if problems := checkFixFiles(r, cfg.BeyondCases); len(problems) > 0 {
		return nil, fmt.Errorf("fix diff check failed (%d):\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
	if problems := checkCoverage(r.gt.Cases); cfg.RequireCoverage && len(problems) > 0 {
		return nil, fmt.Errorf("the v1 coverage conditions are not met (%d):\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
	mp, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(cfg.MatchPolicy))) //nolint:gosec // G304: path from export.yaml
	if err != nil {
		return nil, fmt.Errorf("match policy: %w", err)
	}
	r.matchPolicy = mp
	return r, nil
}

func readModulePath(goMod string) (string, error) {
	data, err := os.ReadFile(goMod) //nolint:gosec // G304: author go.mod
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(data), "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(l), "module "); ok {
			return strings.Trim(strings.TrimSpace(p), `"`), nil
		}
	}
	return "", errors.New("go.mod has no module line")
}

// commitInfo returns HEAD and its commit time, or "unknown" and the Unix
// epoch outside a git checkout. The time is used for every file in the
// tarballs, so the same commit gives the same bytes.
func commitInfo(root string) (string, time.Time) {
	out, err := exec.CommandContext(context.Background(), "git", "-C", root, "log", "-1", "--format=%H %ct").Output() //nolint:gosec // G204: fixed program
	if err != nil {
		return "unknown", time.Unix(0, 0).UTC()
	}
	f := strings.Fields(string(out))
	if len(f) != 2 {
		return "unknown", time.Unix(0, 0).UTC()
	}
	sec, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return "unknown", time.Unix(0, 0).UTC()
	}
	return f[0], time.Unix(sec, 0).UTC()
}

// caseDir is a loaded case with its documentation.
type caseDir struct {
	c      *gt.Case
	readme []byte
}

func loadCases(root string) ([]*caseDir, error) {
	dirs, err := filepath.Glob(filepath.Join(root, "cases", "VA-*"))
	if err != nil {
		return nil, err
	}
	sort.Strings(dirs)
	var out []*caseDir
	for _, d := range dirs {
		c, err := gt.LoadCase(filepath.Join(d, "case.yaml"))
		if err != nil {
			return nil, err
		}
		if filepath.Base(d) != c.ID {
			return nil, fmt.Errorf("%s: directory name differs from id %s", d, c.ID)
		}
		readme, err := os.ReadFile(filepath.Join(d, "README.md")) //nolint:gosec // G304: case directory
		if err != nil {
			return nil, fmt.Errorf("%s: README.md is required: %w", c.ID, err)
		}
		if err := checkReadme(c, readme); err != nil {
			return nil, err
		}
		if _, err := os.Stat(filepath.Join(d, "exploit_test.go")); err != nil {
			return nil, fmt.Errorf("%s: exploit_test.go is required (no case without an exploit test)", c.ID)
		}
		out = append(out, &caseDir{c: c, readme: readme})
	}
	return out, nil
}

// groundTruth resolves the markers of every case in both trees.
func groundTruth(r *result, cases []*caseDir) (*gt.GroundTruth, error) {
	g := &gt.GroundTruth{SchemaVersion: gt.SchemaVersion, Version: r.version, Commit: r.commit, Cases: []gt.Entry{}}
	used := map[string]map[string]bool{gt.Vulnerable: {}, gt.Secure: {}}
	var errs []error
	for _, cd := range cases {
		c := cd.c
		e := gt.Entry{
			ID: c.ID, Title: c.Title, Status: c.Status, Trap: c.Trap, OWASP: c.OWASP, CWE: c.CWE,
			Difficulty: c.Difficulty, DetectableBy: nonNil(c.DetectableBy), Lures: c.Lures, HTTP: c.HTTP,
			Variants: map[string]gt.VariantGT{},
		}
		for _, v := range gt.Variants {
			vg := gt.VariantGT{Real: !c.Trap && v == gt.Vulnerable, Locations: []gt.Location{}}
			for _, role := range c.Roles() {
				loc, ok := r.trees[v].markers[role.Marker]
				used[v][role.Marker] = true
				switch {
				case ok:
					loc.Role = role.Role
					if path.Base(loc.File) == "go.mod" && loc.Commit == "" {
						loc.Module = requiredModule(r.trees[v].files[loc.File], loc.Line)
					}
					vg.Locations = append(vg.Locations, loc)
				case role.Role == "sink" || v == gt.Vulnerable:
					// The sink must exist in both trees (the fixed sink is
					// where a secure-build finding is a false positive);
					// other locations at least in the vulnerable tree.
					errs = append(errs, fmt.Errorf("%s: marker %q not found in the %s tree", c.ID, role.Marker, v))
				}
			}
			e.Variants[v] = vg
		}
		if c.Status != "pool" {
			g.Cases = append(g.Cases, e)
		}
	}
	for _, v := range gt.Variants {
		var stray []string
		for m := range r.trees[v].markers {
			if !used[v][m] {
				stray = append(stray, m)
			}
		}
		sort.Strings(stray)
		for _, m := range stray {
			errs = append(errs, fmt.Errorf("marker %q in the %s tree belongs to no case location", m, v))
		}
	}
	return g, errors.Join(errs...)
}

// requiredModule returns the module path of a require line of go.mod
// ("\tgithub.com/x/y v1.2.3 // indirect"), or "" for any other line.
func requiredModule(f *file, line int) string {
	if f == nil {
		return ""
	}
	lines := strings.Split(string(f.data), "\n")
	if line < 1 || line > len(lines) {
		return ""
	}
	fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(lines[line-1]), "require "))
	if len(fields) < 2 || !strings.HasPrefix(fields[1], "v") {
		return ""
	}
	return fields[0]
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
