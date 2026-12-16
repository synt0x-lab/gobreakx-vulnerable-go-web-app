package main

import (
	"bytes"
	"fmt"
	"go/build/constraint"
	"go/format"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

// file is one file of an exported tree.
type file struct {
	data []byte
	exec bool
	// src is the author-tree path the file was exported from.
	src string
	// delivery marks a case's delivery file (cases/<id>/files/...).
	delivery bool
}

// tree is an exported variant: neutral path → file, plus the resolved
// markers ("<case id> <role>" → location).
type tree struct {
	variant string
	files   map[string]*file
	markers map[string]gt.Location
}

var (
	markerRE      = regexp.MustCompile(`^(.*?)\s*(?://|#)\s*gbx:(VA-[A-Z]+-[0-9]+) (source|sink|hop[0-9]+)\s*$`)
	variantNameRE = regexp.MustCompile(`^(.+)_(vuln|secure)((?:_test)?\.go)$`)
	variantDotRE  = regexp.MustCompile(`^(.+)\.(vuln|secure)((?:\.[^.]+)?)$`)
)

// buildTree exports one variant of the author tree.
func buildTree(root string, cfg *config, variant string) (*tree, error) {
	t := &tree{variant: variant, files: map[string]*file{}, markers: map[string]gt.Location{}}
	srcs, err := listFiles(root, cfg)
	if err != nil {
		return nil, err
	}
	delivery, err := caseFiles(root)
	if err != nil {
		return nil, err
	}
	for _, src := range append(srcs, sortedKeys(delivery)...) {
		logical, isDelivery := delivery[src]
		if !isDelivery {
			logical = src
		}
		dst, keep, err := neutralName(logical, variant)
		if err != nil {
			return nil, err
		}
		if !keep {
			continue
		}
		full := filepath.Join(root, filepath.FromSlash(src))
		data, err := os.ReadFile(full) //nolint:gosec // G304: path from the export allow-list
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(full)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(src, ".go") {
			data, keep, err = applyConstraint(src, data, variant)
			if err != nil {
				return nil, err
			}
			if !keep {
				continue
			}
		}
		data, marks, err := stripMarkers(src, data)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(src, ".go") {
			formatted, err := format.Source(data)
			if err != nil {
				return nil, fmt.Errorf("%s: formatting after export: %w", src, err)
			}
			if bytes.Count(formatted, []byte("\n")) != bytes.Count(data, []byte("\n")) {
				return nil, fmt.Errorf("%s: formatting changed the number of lines; marker lines would be wrong (run gofmt on the author tree)", src)
			}
			data = formatted
		}
		// A case's delivery file may replace an author file in its variant:
		// the vulnerable tree's go.mod and go.sum, for example. Delivery
		// files come after all author files; the replaced file's markers go
		// with it.
		if prev, dup := t.files[dst]; dup {
			if prev.delivery || !isDelivery {
				return nil, fmt.Errorf("%s and %s both export to %s", prev.src, src, dst)
			}
			for m, loc := range t.markers {
				if loc.File == dst {
					delete(t.markers, m)
				}
			}
		}
		t.files[dst] = &file{data: data, exec: info.Mode()&0o100 != 0, src: src, delivery: isDelivery}
		for m, line := range marks {
			if _, dup := t.markers[m]; dup {
				return nil, fmt.Errorf("marker %q is used more than once in the %s tree", m, variant)
			}
			t.markers[m] = gt.Location{File: dst, Line: line}
		}
	}
	readme, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(cfg.Readme))) //nolint:gosec // G304: path from export.yaml
	if err != nil {
		return nil, fmt.Errorf("neutral README: %w", err)
	}
	t.files["README.md"] = &file{data: readme, src: cfg.Readme}
	return t, nil
}

// listFiles returns the author-tree files selected by the export
// configuration, as sorted slash paths.
func listFiles(root string, cfg *config) ([]string, error) {
	var out []string
	for _, inc := range cfg.Include {
		start := filepath.Join(root, filepath.FromSlash(inc))
		err := filepath.WalkDir(start, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if cfg.excluded(rel) || strings.HasPrefix(d.Name(), ".") && rel != inc {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return fmt.Errorf("%s: symbolic links are not exported", rel)
			}
			if !d.IsDir() {
				out = append(out, rel)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("include %q: %w", inc, err)
		}
	}
	sort.Strings(out)
	return out, nil
}

// caseFiles returns the delivery files of the cases (cases/<id>/files/...),
// mapped to their path in the exported tree. They live outside their real
// location in the author tree, so that for example a workflow never runs in
// the author repository.
func caseFiles(root string) (map[string]string, error) {
	out := map[string]string{}
	dirs, err := filepath.Glob(filepath.Join(root, "cases", "*", "files"))
	if err != nil {
		return nil, err
	}
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return fmt.Errorf("%s: symbolic links are not exported", p)
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			logical, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			out[filepath.ToSlash(rel)] = filepath.ToSlash(logical)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// neutralName decides whether src belongs to variant and returns its path
// in the exported tree.
func neutralName(src, variant string) (dst string, keep bool, err error) {
	dir, base := path.Split(src)
	var m []string
	if strings.HasSuffix(base, ".go") {
		m = variantNameRE.FindStringSubmatch(base)
	} else {
		m = variantDotRE.FindStringSubmatch(base)
	}
	if m == nil {
		return src, true, nil
	}
	own := map[string]string{"vuln": gt.Vulnerable, "secure": gt.Secure}[m[2]]
	if own != variant {
		return "", false, nil
	}
	return dir + m[1] + m[3], true, nil
}

// applyConstraint evaluates a //go:build line that refers to the secure or
// practice tags. Such a line is removed (with the blank line after it) and
// must match the file name convention.
func applyConstraint(src string, data []byte, variant string) ([]byte, bool, error) {
	lines := strings.SplitAfter(string(data), "\n")
	for i, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "package ") {
			break
		}
		if !constraint.IsGoBuild(trimmed) {
			continue
		}
		expr, err := constraint.Parse(trimmed)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", src, err)
		}
		tags := map[string]bool{}
		expr.Eval(func(tag string) bool { tags[tag] = true; return true })
		if tags["practice"] {
			return nil, false, nil // practice mode is never part of a scan tree
		}
		if !tags["secure"] {
			continue
		}
		s := expr.String()
		if s != "secure" && s != "!secure" {
			return nil, false, fmt.Errorf("%s: build constraint %q: only 'secure' or '!secure' may use the secure tag", src, s)
		}
		_, base := path.Split(src)
		m := variantNameRE.FindStringSubmatch(base)
		if m == nil || (m[2] == "vuln") != (s == "!secure") {
			return nil, false, fmt.Errorf("%s: build constraint %q does not match the file name (want _vuln.go for !secure, _secure.go for secure)", src, s)
		}
		if (s == "secure") != (variant == gt.Secure) {
			return nil, false, nil
		}
		rest := lines[i+1:]
		if len(rest) > 0 && strings.TrimSpace(rest[0]) == "" {
			rest = rest[1:]
		}
		return []byte(strings.Join(lines[:i], "") + strings.Join(rest, "")), true, nil
	}
	_, base := path.Split(src)
	if variantNameRE.MatchString(base) {
		return nil, false, fmt.Errorf("%s: variant file without a 'secure' build constraint", src)
	}
	return data, true, nil
}

// stripMarkers removes gbx marker comments and returns the 1-based line of
// each marker in the stripped content. A marker alone on a line is removed
// with its line and marks the next remaining line.
func stripMarkers(src string, data []byte) ([]byte, map[string]int, error) {
	if !bytes.Contains(data, []byte("gbx:")) {
		return data, nil, nil
	}
	lines := strings.SplitAfter(string(data), "\n")
	var out strings.Builder
	marks := map[string]int{}
	var pending []string
	n := 0
	for _, l := range lines {
		if l == "" {
			continue
		}
		body := strings.TrimRight(l, "\r\n")
		m := markerRE.FindStringSubmatch(body)
		if m == nil {
			if strings.Contains(body, "gbx:") {
				return nil, nil, fmt.Errorf("%s: malformed gbx marker: %q", src, strings.TrimSpace(body))
			}
			n++
			out.WriteString(l)
			for _, p := range pending {
				marks[p] = n
			}
			pending = nil
			continue
		}
		key := m[2] + " " + m[3]
		if _, dup := marks[key]; dup || contains(pending, key) {
			return nil, nil, fmt.Errorf("%s: marker %q used twice", src, key)
		}
		if strings.TrimSpace(m[1]) == "" {
			pending = append(pending, key)
			continue
		}
		n++
		out.WriteString(strings.TrimRight(m[1], " \t") + l[len(body):])
		marks[key] = n
		for _, p := range pending {
			marks[p] = n
		}
		pending = nil
	}
	if len(pending) > 0 {
		return nil, nil, fmt.Errorf("%s: marker %v at end of file marks no line", src, pending)
	}
	return []byte(out.String()), marks, nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
