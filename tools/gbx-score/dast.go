package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

// Report formats of a tool run.
const (
	formatSARIF = "sarif"
	formatZAP   = "zap-json"
)

// zapReport is the subset of ZAP's traditional JSON report the scorer reads.
type zapReport struct {
	Site []struct {
		Alerts []struct {
			PluginID  string `json:"pluginid"`
			AlertRef  string `json:"alertRef"`
			Name      string `json:"name"`
			CWE       string `json:"cweid"`
			Instances []struct {
				URI    string `json:"uri"`
				Method string `json:"method"`
				Param  string `json:"param"`
			} `json:"instances"`
		} `json:"alerts"`
	} `json:"site"`
}

// readZAP returns one finding per alert instance, with the request path
// (escaped, without query) in URL. Identical findings are merged.
func readZAP(file string) ([]finding, error) {
	data, err := os.ReadFile(file) //nolint:gosec // G304: path from the run manifest
	if err != nil {
		return nil, err
	}
	var rep zapReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	seen := map[string]bool{}
	var out []finding
	for _, site := range rep.Site {
		for _, a := range site.Alerts {
			rule := a.AlertRef
			if rule == "" {
				rule = a.PluginID
			}
			var cwe []int
			if n, err := strconv.Atoi(a.CWE); err == nil && n > 0 {
				cwe = []int{n}
			}
			for _, in := range a.Instances {
				u, err := url.Parse(in.URI)
				if err != nil {
					continue
				}
				f := finding{Rule: rule, Name: a.Name, Method: strings.ToUpper(in.Method), URL: u.EscapedPath(), Param: in.Param, CWE: cwe}
				key := f.Rule + " " + f.Method + " " + f.URL + " " + f.Param
				if !seen[key] {
					seen[key] = true
					out = append(out, f)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		return out[i].Rule < out[j].Rule
	})
	return out, nil
}

var templateParamRE = regexp.MustCompile(`\\\{[^}/]+\\\}`)

// pathPattern turns an OpenAPI-style path template into a regular
// expression: {name} matches one path segment; a template ending in "/"
// also matches every path below it.
func pathPattern(tmpl string) *regexp.Regexp {
	re := templateParamRE.ReplaceAllString(regexp.QuoteMeta(tmpl), `[^/]+`)
	if strings.HasSuffix(tmpl, "/") {
		return regexp.MustCompile(`^` + re + `.*$`)
	}
	return regexp.MustCompile(`^` + re + `/?$`)
}

// onRequest reports whether a DAST finding is on the request coordinates
// of a case: the path matches the template, and method and parameter agree
// when both sides name one.
func onRequest(f finding, h *gt.HTTP, re *regexp.Regexp) bool {
	if h == nil || !re.MatchString(f.URL) {
		return false
	}
	if f.Method != "" && h.Method != "" && !strings.EqualFold(f.Method, h.Method) {
		return false
	}
	if f.Param != "" && h.Param != nil && !strings.EqualFold(f.Param, h.Param.Name) {
		return false
	}
	return true
}
