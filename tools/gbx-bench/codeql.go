package main

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/toolfetch"
)

// codeqlSuites are the default code-scanning suites of the bundle, the
// queries GitHub's default setup runs.
var codeqlSuites = map[string]string{
	"go":                    "codeql/go-queries:codeql-suites/go-code-scanning.qls",
	"javascript-typescript": "codeql/javascript-queries:codeql-suites/javascript-code-scanning.qls",
}

func prepareCodeQL(_, cache string) (*toolRun, func(job) error, error) {
	archive, sum, err := toolfetch.Fetch(cache, "codeql-bundle")
	if err != nil {
		return nil, nil, err
	}
	pin := toolfetch.Pins["codeql-bundle"]
	dir := filepath.Join(cache, "codeql-bundle-"+pin.Version)
	bin := filepath.Join(dir, "codeql", "codeql")
	if _, err := os.Stat(bin); err != nil {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, nil, err
		}
		x := exec.CommandContext(ctx, "tar", "-xzf", archive, "-C", dir) //nolint:gosec // G204: verified cache file
		x.Stderr = os.Stderr
		if err := x.Run(); err != nil {
			return nil, nil, fmt.Errorf("extracting the CodeQL bundle: %w", err)
		}
	}
	work := filepath.Join(cache, "bench-codeql")
	if err := os.MkdirAll(work, 0o750); err != nil {
		return nil, nil, err
	}
	tr := &toolRun{
		Name: "codeql", Class: "sast", Version: pin.Version, Digest: "sha256:" + sum,
		Config: "bundle query packs, default code-scanning suites (go-code-scanning, javascript-code-scanning)",
		Command: "codeql database create --db-cluster --language=go,javascript-typescript --source-root . <db>; " +
			"codeql database analyze <db>/<lang> <lang>-code-scanning.qls --format=sarif-latest (one SARIF run per language)",
		RuleMapX: &claimRef{
			Tool: "codeql", ToolVersion: pin.Version, Languages: []string{"go", "javascript", "typescript"},
			Runs: []claimRun{{Run: "source", Configuration: "code-scanning"}},
		},
	}
	return tr, func(j job) error {
		db := filepath.Join(work, "db-"+j.variant)
		if err := os.RemoveAll(db); err != nil {
			return err
		}
		env := []string{"GOFLAGS=-mod=mod", "GOTOOLCHAIN=local"}
		if err := hostRun([]string{
			bin, "database", "create", db, "--db-cluster", "--language=go,javascript-typescript",
			"--source-root", j.scanRoot, "--overwrite", "--threads=0",
		}, env...); err != nil {
			return err
		}
		var parts []string
		for _, lang := range []string{"go", "javascript-typescript"} {
			part := filepath.Join(work, "codeql-"+lang+"-"+j.variant+".sarif")
			langDB := filepath.Join(db, strings.Split(lang, "-")[0])
			if err := hostRun([]string{
				bin, "database", "analyze", langDB, codeqlSuites[lang], "--format=sarif-latest",
				"--output=" + part, "--threads=0", "--no-sarif-add-snippets",
			}, env...); err != nil {
				return err
			}
			parts = append(parts, part)
		}
		return mergeSARIF(parts, j.report)
	}, nil
}

// mergeSARIF writes one SARIF log with the runs of all parts.
func mergeSARIF(parts []string, dst string) error {
	var merged map[string]any
	var runs []any
	for _, p := range parts {
		data, err := os.ReadFile(p) //nolint:gosec // G304: report written by this program
		if err != nil {
			return err
		}
		var log map[string]any
		if err := json.Unmarshal(data, &log); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		r, _ := log["runs"].([]any)
		runs = append(runs, r...)
		if merged == nil {
			merged = log
		}
	}
	merged["runs"] = runs
	data, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o644) //nolint:gosec // G306: published report
}

// unzip extracts a zip archive into dir, refusing paths outside it.
func unzip(archive, dir string) error {
	zr, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			if err := root.MkdirAll(f.Name, 0o750); err != nil {
				return err
			}
			continue
		}
		if err := root.MkdirAll(filepath.Dir(f.Name), 0o750); err != nil {
			return err
		}
		if err := copyZipFile(root, f); err != nil {
			return err
		}
	}
	return nil
}

func copyZipFile(root *os.Root, f *zip.File) error {
	in, err := f.Open()
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := root.Create(f.Name)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(in, 1<<30)); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
