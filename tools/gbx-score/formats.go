package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Report formats besides SARIF and ZAP's JSON report.
const (
	// formatTrufflehog is TruffleHog's --json output: one JSON object per line.
	formatTrufflehog = "trufflehog-jsonl"
	// formatActionlint is actionlint's -format '{{json .}}' output.
	formatActionlint = "actionlint-json"
	// formatNuclei is Nuclei's -jsonl output (request findings).
	formatNuclei = "nuclei-jsonl"
)

// readReport reads one report of a tool run in its format.
func readReport(format, file, scanRoot string) ([]finding, error) {
	switch format {
	case "", formatSARIF:
		return readSARIF(file, scanRoot)
	case formatZAP:
		return readZAP(file)
	case formatTrufflehog:
		return readTrufflehog(file, scanRoot)
	case formatActionlint:
		return readActionlint(file, scanRoot)
	case formatNuclei:
		return readNuclei(file)
	}
	return nil, fmt.Errorf("unknown report format %q", format)
}

// requestFormat reports whether a format holds request findings (DAST).
func requestFormat(format string) bool {
	return format == formatZAP || format == formatNuclei
}

// lines calls f for every non-empty line of a JSON-lines file.
func lines(file string, f func([]byte) error) error {
	data, err := os.ReadFile(file) //nolint:gosec // G304: path from the run manifest
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	n := 0
	for sc.Scan() {
		n++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := f(line); err != nil {
			return fmt.Errorf("%s:%d: %w", file, n, err)
		}
	}
	return sc.Err()
}

type trufflehogResult struct {
	DetectorName   string `json:"DetectorName"`
	SourceMetadata struct {
		Data struct {
			Filesystem *struct {
				File string `json:"file"`
				Line int    `json:"line"`
			} `json:"Filesystem"`
			Git *struct {
				Commit string `json:"commit"`
				File   string `json:"file"`
				Line   int    `json:"line"`
			} `json:"Git"`
		} `json:"Data"`
	} `json:"SourceMetadata"`
}

func readTrufflehog(file, scanRoot string) ([]finding, error) {
	var out []finding
	err := lines(file, func(b []byte) error {
		var r trufflehogResult
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		if r.DetectorName == "" {
			return nil // log lines and summaries
		}
		f := finding{Rule: r.DetectorName, CWE: []int{}, text: r.DetectorName}
		switch d := r.SourceMetadata.Data; {
		case d.Git != nil:
			f.File, f.Line, f.Commit = relPath("", d.Git.File, scanRoot), d.Git.Line, d.Git.Commit
		case d.Filesystem != nil:
			f.File, f.Line = relPath("", d.Filesystem.File, scanRoot), d.Filesystem.Line
		default:
			return nil
		}
		out = append(out, f)
		return nil
	})
	return out, err
}

type actionlintError struct {
	Message  string `json:"message"`
	Filepath string `json:"filepath"`
	Line     int    `json:"line"`
	Kind     string `json:"kind"`
}

func readActionlint(file, scanRoot string) ([]finding, error) {
	data, err := os.ReadFile(file) //nolint:gosec // G304: path from the run manifest
	if err != nil {
		return nil, err
	}
	var errs []actionlintError
	if len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &errs); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
	}
	out := make([]finding, 0, len(errs))
	for _, e := range errs {
		rule := e.Kind
		if e.Kind == "expression" && strings.Contains(e.Message, "potentially untrusted") {
			// actionlint's one check that is a security finding: untrusted
			// input used directly in an inline script.
			rule = "expression/untrusted-input"
		}
		out = append(out, finding{Rule: rule, File: relPath("", e.Filepath, scanRoot), Line: e.Line, CWE: []int{}, text: e.Kind + "\n" + e.Message})
	}
	return out, nil
}

type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string `json:"name"`
		Classification *struct {
			CWE []string `json:"cwe-id"`
		} `json:"classification"`
	} `json:"info"`
	Type      string `json:"type"`
	MatchedAt string `json:"matched-at"`
	Request   string `json:"request"`
}

// readNuclei returns the HTTP findings of a Nuclei run; method and
// parameter come from the request line and the fuzzing metadata when
// present. Identical findings are merged.
func readNuclei(file string) ([]finding, error) {
	seen := map[string]bool{}
	var out []finding
	err := lines(file, func(b []byte) error {
		var r nucleiResult
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		if r.Type != "" && r.Type != "http" {
			return nil
		}
		u, err := url.Parse(r.MatchedAt)
		if err != nil || u.Host == "" {
			return nil //nolint:nilerr // not a URL: a network-level finding
		}
		f := finding{Rule: r.TemplateID, Name: r.Info.Name, URL: u.EscapedPath(), CWE: []int{}}
		if m, _, ok := strings.Cut(r.Request, " "); ok && m == strings.ToUpper(m) && len(m) <= 7 {
			f.Method = m
		}
		if r.Info.Classification != nil {
			for _, c := range r.Info.Classification.CWE {
				if n, err := strconv.Atoi(strings.TrimPrefix(strings.ToLower(c), "cwe-")); err == nil && n > 0 {
					f.CWE = append(f.CWE, n)
				}
			}
		}
		key := f.Rule + " " + f.Method + " " + f.URL
		if !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		return out[i].Rule < out[j].Rule
	})
	return out, err
}
