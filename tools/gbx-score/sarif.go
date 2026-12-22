package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// finding is one SARIF result reduced to what the match policy needs.
type finding struct {
	Rule string `json:"rule"`
	Name string `json:"name,omitempty"`
	// Source findings (SAST): file and start line in the scanned tree.
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
	// Request findings (DAST): method, escaped path and parameter.
	Method string `json:"method,omitempty"`
	URL    string `json:"url,omitempty"`
	Param  string `json:"param,omitempty"`
	// Commit is the commit a history scanner found the file in.
	Commit string `json:"commit,omitempty"`
	CWE    []int  `json:"cwe"`
	// CWESource says where CWE came from when the tool gave none:
	// "rule-map" (the run's reviewed rule→CWE table) or "class-default"
	// (the tool's class implies it, e.g. CWE-798 for a secret scanner).
	CWESource string `json:"cweSource,omitempty"`
	// Claim is what the rule claims about the case it hit (claims.go):
	// primary, accepted, none or unknown.
	Claim string `json:"claim,omitempty"`
	// text is the finding's message and rule text, used to find the module
	// a dependency finding names.
	text string
	// level is the SARIF result level.
	level string
}

// The subset of SARIF 2.1.0 the scorer reads.
type sarifLog struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Rules []sarifRule `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		OriginalURIBaseIDs map[string]struct {
			URI string `json:"uri"`
		} `json:"originalUriBaseIds"`
		Results []struct {
			RuleID     string          `json:"ruleId"`
			RuleIndex  *int            `json:"ruleIndex"`
			Level      string          `json:"level"`
			Properties json.RawMessage `json:"properties"`
			Message    struct {
				Text string `json:"text"`
			} `json:"message"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
			Locations           []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI       string `json:"uri"`
						URIBaseID string `json:"uriBaseId"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

type sarifRule struct {
	ID               string `json:"id"`
	ShortDescription struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
	HelpURI       string          `json:"helpUri"`
	Properties    json.RawMessage `json:"properties"`
	Relationships []struct {
		Target struct {
			ID            string `json:"id"`
			ToolComponent struct {
				Name string `json:"name"`
			} `json:"toolComponent"`
		} `json:"target"`
	} `json:"relationships"`
}

var cweRE = regexp.MustCompile(`(?i)\bCWE[-_ :]?(\d+)\b|/definitions/(\d+)\.html`)

// cwesIn collects CWE IDs mentioned anywhere in a JSON value (tags, cwe
// properties) or in plain strings.
func cwesIn(set map[int]bool, raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return
	}
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			addCWEs(set, t)
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for k, e := range t {
				// A bare number under a "cwe" key is a CWE ID too.
				if strings.EqualFold(k, "cwe") {
					switch n := e.(type) {
					case float64:
						set[int(n)] = true
					case string:
						if i, err := strconv.Atoi(n); err == nil {
							set[i] = true
						}
					}
				}
				walk(e)
			}
		}
	}
	walk(v)
}

func addCWEs(set map[int]bool, s string) {
	for _, m := range cweRE.FindAllStringSubmatch(s, -1) {
		d := m[1]
		if d == "" {
			d = m[2]
		}
		if i, err := strconv.Atoi(d); err == nil && i > 0 {
			set[i] = true
		}
	}
}

func (r *sarifRule) cwes() map[int]bool {
	set := map[int]bool{}
	cwesIn(set, r.Properties)
	addCWEs(set, r.HelpURI)
	for _, rel := range r.Relationships {
		if strings.EqualFold(rel.Target.ToolComponent.Name, "CWE") {
			if i, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(rel.Target.ID), "CWE-")); err == nil {
				set[i] = true
			}
		}
	}
	return set
}

// readSARIF returns the findings of a SARIF file with paths relative to
// scanRoot, the directory the scanned tree was extracted to.
func readSARIF(file, scanRoot string) ([]finding, error) {
	data, err := os.ReadFile(file) //nolint:gosec // G304: path from the run manifest
	if err != nil {
		return nil, err
	}
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	var out []finding
	for _, run := range log.Runs {
		rules := map[string]*sarifRule{}
		for i := range run.Tool.Driver.Rules {
			rules[run.Tool.Driver.Rules[i].ID] = &run.Tool.Driver.Rules[i]
		}
		for _, res := range run.Results {
			rule := rules[res.RuleID]
			if rule == nil && res.RuleIndex != nil && *res.RuleIndex < len(run.Tool.Driver.Rules) {
				rule = &run.Tool.Driver.Rules[*res.RuleIndex]
			}
			set := map[int]bool{}
			if rule != nil {
				set = rule.cwes()
			}
			cwesIn(set, res.Properties)
			cwe := make([]int, 0, len(set))
			for c := range set {
				cwe = append(cwe, c)
			}
			sort.Ints(cwe)
			if len(res.Locations) == 0 {
				continue
			}
			pl := res.Locations[0].PhysicalLocation
			base := ""
			if b, ok := run.OriginalURIBaseIDs[pl.ArtifactLocation.URIBaseID]; ok {
				base = b.URI
			}
			text := res.RuleID + "\n" + res.Message.Text
			if rule != nil {
				text += "\n" + rule.ShortDescription.Text
			}
			out = append(out, finding{
				Rule:   res.RuleID,
				File:   relPath(base, pl.ArtifactLocation.URI, scanRoot),
				Line:   pl.Region.StartLine,
				Commit: res.PartialFingerprints["commitSha"],
				CWE:    cwe,
				text:   text,
				level:  res.Level,
			})
		}
	}
	return out, nil
}

// relPath turns a SARIF artifact URI into a slash path relative to the
// root of the scanned tree.
func relPath(base, uri, scanRoot string) string {
	u := base + uri
	if strings.HasPrefix(u, "file://") {
		if p, err := url.Parse(u); err == nil {
			u = p.Path
		}
	} else if p, err := url.PathUnescape(u); err == nil {
		u = p
	}
	root := strings.TrimSuffix(path.Clean(strings.ReplaceAll(scanRoot, `\`, "/")), "/") + "/"
	if rest, ok := strings.CutPrefix(u, root); ok {
		u = rest
	}
	return strings.TrimPrefix(path.Clean(u), "./")
}
