package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

//go:embed schema/*.json
var schemas embed.FS

// archive is a set of files to be packed: slash path → file.
type archive map[string]*file

// write puts the exported trees and the release tarballs under out.
func (r *result) write(out string) error {
	for _, v := range gt.Variants {
		dir := filepath.Join(out, "export", v)
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
		if err := writeDir(dir, r.trees[v].files); err != nil {
			return err
		}
	}
	rel := filepath.Join(out, "release")
	if err := os.RemoveAll(rel); err != nil {
		return err
	}
	if err := os.MkdirAll(rel, 0o750); err != nil {
		return err
	}
	top := "gobreakx-" + r.version + "/"
	for _, v := range gt.Variants {
		if err := r.tarball(filepath.Join(rel, "gobreakx-"+r.version+"-"+v+"-src.tar.gz"), top, r.trees[v].files); err != nil {
			return err
		}
	}
	if r.git != nil {
		// The vulnerable tree with its Git history, for secret scanners
		// that read history; the plain tarball above has no .git.
		withGit := maps.Clone(r.trees[gt.Vulnerable].files)
		maps.Copy(withGit, r.git)
		if err := writeDir(filepath.Join(out, "export", gt.Vulnerable), r.git); err != nil {
			return err
		}
		if err := r.tarball(filepath.Join(rel, "gobreakx-"+r.version+"-"+gt.Vulnerable+"-src.git.tar.gz"), top, withGit); err != nil {
			return err
		}
	}
	gtFiles, err := r.groundTruthFiles()
	if err != nil {
		return err
	}
	if err := r.tarball(filepath.Join(rel, "gobreakx-"+r.version+"-groundtruth.tar.gz"), "", gtFiles); err != nil {
		return err
	}
	site, err := r.siteFiles()
	if err != nil {
		return err
	}
	return r.tarball(filepath.Join(rel, "gobreakx-"+r.version+"-site.tar.gz"), "", site)
}

func writeDir(dir string, files map[string]*file) error {
	for name, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return err
		}
		mode := fs.FileMode(0o644)
		if f.exec {
			mode = 0o755
		}
		if err := os.WriteFile(p, f.data, mode); err != nil {
			return err
		}
	}
	return nil
}

// tarball writes a deterministic .tar.gz: sorted entries, directories
// included, fixed owner, mode and time, gzip header without name and time.
func (r *result) tarball(dst, prefix string, files map[string]*file) error {
	names := make([]string, 0, len(files))
	dirs := map[string]bool{}
	if prefix != "" {
		dirs[strings.TrimSuffix(prefix, "/")] = true
	}
	for n := range files {
		names = append(names, prefix+n)
		for d := path.Dir(prefix + n); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	for d := range dirs {
		names = append(names, d+"/")
	}
	sort.Strings(names)

	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)
	for _, n := range names {
		hdr := &tar.Header{Name: n, ModTime: r.mtime, Format: tar.FormatPAX, Uname: "", Gname: ""}
		if strings.HasSuffix(n, "/") {
			hdr.Typeflag, hdr.Mode = tar.TypeDir, 0o755
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			continue
		}
		f := files[strings.TrimPrefix(n, prefix)]
		hdr.Typeflag, hdr.Mode, hdr.Size = tar.TypeReg, 0o644, int64(len(f.data))
		if f.exec {
			hdr.Mode = 0o755
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(f.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return os.WriteFile(dst, buf.Bytes(), 0o644) //nolint:gosec // G306: release artefact, world-readable by design
}

func jsonFile(v any) (*file, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return &file{data: append(data, '\n')}, nil
}

func schemaFile(name string) (*file, error) {
	data, err := schemas.ReadFile("schema/" + name)
	if err != nil {
		return nil, err
	}
	return &file{data: data}, nil
}

// benchmarkCategory maps case classes to OWASP Benchmark category names
// where one exists; other classes use their lower-case class name.
var benchmarkCategory = map[string]string{
	"SQLI": "sqli", "TRAV": "pathtraver", "CMDI": "cmdi", "XSS": "xss",
}

// groundTruthFiles returns the content of groundtruth.tar.gz.
func (r *result) groundTruthFiles() (archive, error) {
	a := archive{}
	var err error
	if a["groundtruth.json"], err = jsonFile(r.gt); err != nil {
		return nil, err
	}
	if a["schema/groundtruth.schema.json"], err = schemaFile("groundtruth.schema.json"); err != nil {
		return nil, err
	}
	a["MATCH-POLICY.md"] = &file{data: r.matchPolicy}
	for _, v := range gt.Variants {
		var buf bytes.Buffer
		buf.WriteString("# test name, category, real vulnerability, cwe\n")
		w := csv.NewWriter(&buf)
		for _, cd := range r.cases {
			c := cd.c
			if c.Status == "pool" {
				continue
			}
			cat, ok := benchmarkCategory[c.Class()]
			if !ok {
				cat = strings.ToLower(c.Class())
			}
			isReal := !c.Trap && v == gt.Vulnerable
			if err := w.Write([]string{c.ID, cat, strconv.FormatBool(isReal), strconv.Itoa(c.CWE.Primary)}); err != nil {
				return nil, err
			}
		}
		w.Flush()
		if err := w.Error(); err != nil {
			return nil, err
		}
		a["expectedresults-"+v+".csv"] = &file{data: buf.Bytes()}
	}
	return a, nil
}

// manifest is manifest.json of the site package.
type manifest struct {
	SchemaVersion int    `json:"schemaVersion"`
	Version       string `json:"version"`
	Commit        string `json:"commit"`
	CWEVersion    string `json:"cweVersion"`
	ASVSVersion   string `json:"asvsVersion"`
	Date          string `json:"date"`
}

// siteCase is cases/<id>.json of the site package.
type siteCase struct {
	*gt.Case
	Locations map[string][]gt.Location `json:"locations"`
}

var (
	rawHTMLRE  = regexp.MustCompile(`<[a-zA-Z/!][^>]*>`)
	wikiLinkRE = regexp.MustCompile(`\[\[[^\]]+\]\]`)
	h1RE       = regexp.MustCompile(`\A# [^\n]*\n+`)
)

// siteFiles returns the content of site.tar.gz (the JSON
// Schemas in schema/ are the normative format).
func (r *result) siteFiles() (archive, error) {
	a := archive{}
	var err error
	if a["manifest.json"], err = jsonFile(manifest{
		SchemaVersion: gt.SchemaVersion, Version: r.version, Commit: r.commit,
		CWEVersion: "5.0", ASVSVersion: "5.0.0", Date: r.mtime.Format(time.DateOnly),
	}); err != nil {
		return nil, err
	}
	entries, err := schemas.ReadDir("schema")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if a["schema/"+e.Name()], err = schemaFile(e.Name()); err != nil {
			return nil, err
		}
	}
	byID := map[string]gt.Entry{}
	for _, e := range r.gt.Cases {
		byID[e.ID] = e
	}
	for _, cd := range r.cases {
		c := cd.c
		if c.Status == "pool" {
			continue
		}
		sc := siteCase{Case: c, Locations: map[string][]gt.Location{}}
		for v, vg := range byID[c.ID].Variants {
			sc.Locations[v] = vg.Locations
		}
		if a["cases/"+c.ID+".json"], err = jsonFile(sc); err != nil {
			return nil, err
		}
		body := h1RE.ReplaceAll(cd.readme, nil)
		if err := checkSiteMarkdown(c.ID, body); err != nil {
			return nil, err
		}
		a["cases/"+c.ID+".md"] = &file{data: body}
		a["cases/"+c.ID+".fix.diff"] = &file{data: r.fixDiff(byID[c.ID], c.FixFiles)}
	}
	if a["coverage.json"], err = jsonFile(r.coverage()); err != nil {
		return nil, err
	}
	return a, nil
}

// checkSiteMarkdown enforces the site's rules: no raw HTML and no [[…]]
// links outside fenced code blocks.
func checkSiteMarkdown(id string, md []byte) error {
	inFence := false
	for i, l := range strings.Split(string(md), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		outside := regexp.MustCompile("`[^`]*`").ReplaceAllString(l, "")
		if rawHTMLRE.MatchString(outside) {
			return fmt.Errorf("%s/README.md:%d: raw HTML is not allowed", id, i+2)
		}
		if wikiLinkRE.MatchString(outside) {
			return fmt.Errorf("%s/README.md:%d: [[…]] links are not allowed", id, i+2)
		}
	}
	return nil
}

// fixDiff is the unified diff vulnerable → secure of every file that holds
// a location of the case or is one of its fix_files. Traps have an empty
// diff.
func (r *result) fixDiff(e gt.Entry, fixFiles []string) []byte {
	files := map[string]bool{}
	for _, vg := range e.Variants {
		for _, l := range vg.Locations {
			files[l.File] = true
		}
	}
	for _, f := range fixFiles {
		files[f] = true
	}
	names := make([]string, 0, len(files))
	for f := range files {
		names = append(names, f)
	}
	sort.Strings(names)
	var out bytes.Buffer
	for _, n := range names {
		var a, b []byte
		if f, ok := r.trees[gt.Vulnerable].files[n]; ok {
			a = f.data
		}
		if f, ok := r.trees[gt.Secure].files[n]; ok {
			b = f.data
		}
		out.Write(unifiedDiff("a/"+n, "b/"+n, a, b))
	}
	return out.Bytes()
}

// coverage is coverage.json: OWASP category × difficulty × detector class
// (the coverage conditions of the v1 case set).
type coverage struct {
	Real  []coverageRow  `json:"real"`
	Traps map[string]int `json:"trapsByOwasp"`
}

type coverageRow struct {
	OWASP      string `json:"owasp"`
	Difficulty string `json:"difficulty"`
	Detector   string `json:"detector"`
	Cases      int    `json:"cases"`
}

func (r *result) coverage() coverage {
	counts := map[[3]string]int{}
	cov := coverage{Real: []coverageRow{}, Traps: map[string]int{}}
	for _, e := range r.gt.Cases {
		if e.Status != "v1" {
			continue
		}
		for _, o := range e.OWASP {
			if e.Trap {
				cov.Traps[o]++
				continue
			}
			for _, d := range e.DetectableBy {
				counts[[3]string{o, e.Difficulty, d}]++
			}
		}
	}
	for k, n := range counts {
		cov.Real = append(cov.Real, coverageRow{OWASP: k[0], Difficulty: k[1], Detector: k[2], Cases: n})
	}
	sort.Slice(cov.Real, func(i, j int) bool {
		a, b := cov.Real[i], cov.Real[j]
		return a.OWASP+a.Difficulty+a.Detector < b.OWASP+b.Difficulty+b.Detector
	})
	return cov
}
