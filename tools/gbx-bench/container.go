package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Pinned scanner images. Each is the newest release at least 14 days old
// when it was pinned (2026-12-15); the digest is the multi-platform index.
// Updating one means changing tag and digest together in a reviewed change.
const (
	imgSemgrep    = "semgrep/semgrep:1.187.0@sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062"
	imgOSV        = "ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde"
	imgTrivy      = "aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
	imgGitleaks   = "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
	imgTrufflehog = "trufflesecurity/trufflehog:3.100.1@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452"
	imgHadolint   = "hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d"
	imgCheckov    = "bridgecrew/checkov:3.4.12@sha256:a1953c4c33200d97bc71f740048cae5a5afa8a38fdd8f8fb82842e1e3071e3fb"
	imgZizmor     = "ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516"
	imgActionlint = "rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667"
)

// Rule→CWE maps for tools whose findings carry no CWE (MATCH-POLICY.md,
// rule 2). A rule is mapped by what it detects, never by the case it
// happens to hit, and only when the weakness is unambiguous: the CWE the
// tool's documentation gives, or else the CWE GitHub's CodeQL query for the
// same weakness uses. A key ending in "*" covers every rule with that
// prefix. Unmapped rules stay location-only.
var (
	hadolintCWE = map[string][]int{
		"DL3002": {250},  // last USER is root
		"DL3006": {1104}, // image without an explicit tag
		"DL3007": {1104}, // image tagged latest
		"DL3008": {1104}, // apt-get install without versions
		"DL3013": {1104}, // pip install without versions
		"DL3016": {1104}, // npm install without versions
		"DL3018": {1104}, // apk add without versions
		"DL3028": {1104}, // gem install without versions
	}
	trivyConfigCWE = map[string][]int{
		"DS-0001": {1104}, // ':latest' tag used
		"DS-0002": {250},  // image user should not be root
		"DS-0031": {538},  // secrets passed via build-args or envs (kept in the image)
	}
	checkovCWE = map[string][]int{
		"CKV_DOCKER_3": {250},  // no user created for the container
		"CKV_DOCKER_7": {1104}, // base image without a version tag
		"CKV_DOCKER_8": {250},  // last USER is root
		"CKV_GHA_2":    {78},   // run command vulnerable to shell injection
		"CKV_SECRET_*": {798},  // secrets framework
	}
	zizmorCWE = map[string][]int{
		"zizmor/template-injection":      {94},  // CodeQL actions/code-injection: CWE-94
		"zizmor/dangerous-triggers":      {829}, // CodeQL actions/untrusted-checkout: CWE-829
		"zizmor/unpinned-uses":           {829}, // CodeQL actions/unpinned-tag: CWE-829
		"zizmor/excessive-permissions":   {275}, // CodeQL actions/missing-workflow-permissions: CWE-275
		"zizmor/artipacked":              {522}, // credentials persisted in the checkout
		"zizmor/secrets-inherit":         {200},
		"zizmor/cache-poisoning":         {349},
		"zizmor/bot-conditions":          {290},
		"zizmor/github-env":              {94},
		"zizmor/overprovisioned-secrets": {200},
	}
	actionlintCWE = map[string][]int{
		"expression/untrusted-input": {94}, // untrusted input in an inline script
	}
)

// Default CWEs of tool classes whose findings carry none (MATCH-POLICY.md).
var (
	secretCWE     = []int{798}
	dependencyCWE = []int{1395}
)

// job is one scan of one variant.
type job struct {
	variant  string
	scanRoot string // the extracted tree
	report   string // report file to write (host path)
	cache    string // the tool's cache directory (host path), mounted at /cache
}

// containerTool runs a pinned image on the extracted tree. The tree is
// mounted read-only at its own path, the report directory at /out, and the
// container has no network unless the tool's setup step needs one.
type containerTool struct {
	name, class, image, format, config string
	defaultCWE                         []int
	ruleCWE                            map[string][]int
	// history: scan the vulnerable tree with its Git history
	// (vulnerable-src.git.tar.gz); the secure tree has no history.
	history bool
	// run returns how to invoke the image for a job.
	run func(j job) invocation
	// command is the documented command line.
	command string
	// setup runs once before the scans, with network, e.g. to download a
	// vulnerability database into the cache; it returns a description of
	// what it fetched for the config field.
	setup func(cache string) (string, error)
}

// invocation is one container run.
type invocation struct {
	argv    []string
	env     []string
	workdir string
	mounts  []string
	network bool
	// stdout: the report is the container's standard output.
	stdout bool
	// written is the name the tool gives its report in /out when it
	// cannot be told one; the runner renames it.
	written string
}

func dockerRun(image string, inv invocation, stdout io.Writer) error {
	args := []string{
		"run", "--rm", "--user", strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()),
		"--security-opt", "no-new-privileges", "--cap-drop", "ALL", "-e", "HOME=/tmp", "--tmpfs", "/tmp:exec",
	}
	if !inv.network {
		args = append(args, "--network", "none")
	}
	for _, m := range inv.mounts {
		args = append(args, "-v", m)
	}
	for _, e := range inv.env {
		args = append(args, "-e", e)
	}
	if inv.workdir != "" {
		args = append(args, "-w", inv.workdir)
	}
	args = append(args, image)
	args = append(args, inv.argv...)
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // G204: pinned images, fixed arguments
	cmd.Stdout, cmd.Stderr = stdout, os.Stderr
	return cmd.Run()
}

// imageDigest is the digest part of a pinned image reference.
func imageDigest(image string) string {
	_, d, _ := strings.Cut(image, "@")
	return d
}

func imageVersion(image string) string {
	ref, _, _ := strings.Cut(image, "@")
	_, tag, _ := strings.Cut(ref[strings.LastIndex(ref, "/")+1:], ":")
	return strings.TrimPrefix(tag, "v")
}

func (c containerTool) scanner() scanner {
	return scanner{prepare: func(_, cache string) (*toolRun, func(job) error, error) {
		if err := exec.CommandContext(ctx, "docker", "pull", "-q", c.image).Run(); err != nil { //nolint:gosec // G204: pinned image
			return nil, nil, fmt.Errorf("pulling %s: %w", c.image, err)
		}
		dir := filepath.Join(cache, "bench-"+c.name)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, nil, err
		}
		config := c.config
		if c.setup != nil {
			fetched, err := c.setup(dir)
			if err != nil {
				return nil, nil, fmt.Errorf("%s setup: %w", c.name, err)
			}
			config = strings.TrimPrefix(config+"; "+fetched, "; ")
		}
		tr := &toolRun{
			Name: c.name, Class: c.class, Version: imageVersion(c.image), Digest: imageDigest(c.image),
			Image: c.image, Format: c.format, Config: config, Command: c.command, DefaultCWE: c.defaultCWE, RuleCWE: c.ruleCWE,
			history: c.history,
		}
		return tr, func(j job) error {
			inv := c.run(j)
			inv.workdir = j.scanRoot
			inv.mounts = append([]string{j.scanRoot + ":" + j.scanRoot + ":ro", filepath.Dir(j.report) + ":/out", j.cache + ":/cache"}, inv.mounts...)
			stdout := io.Discard
			if inv.stdout {
				f, err := os.Create(j.report) //nolint:gosec // G304: output path
				if err != nil {
					return err
				}
				defer func() { _ = f.Close() }()
				stdout = f
			}
			// Scanners exit non-zero when they find something; a run
			// counts if it wrote its report.
			err := dockerRun(c.image, inv, stdout)
			if inv.written != "" {
				if rerr := os.Rename(filepath.Join(filepath.Dir(j.report), inv.written), j.report); rerr != nil && err == nil {
					err = rerr
				}
			}
			if st, serr := os.Stat(j.report); serr != nil || (err != nil && st.Size() == 0) {
				if err == nil {
					err = fmt.Errorf("no report at %s", j.report)
				}
				return err
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "gbx-bench: %s exited with %v (report kept)\n", c.name, err)
			}
			return nil
		}, nil
	}}
}

// out is the in-container path of the job's report.
func out(j job) string { return "/out/" + filepath.Base(j.report) }

// fetchFile downloads url into dst (no pinned checksum: rule packs and
// databases that change daily) and returns its SHA-256.
func fetchFile(url, dst string) (string, error) {
	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Get(url) //nolint:noctx,gosec // one-shot CLI download from a fixed URL
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	f, err := os.Create(dst) //nolint:gosec // G304: cache path
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 1<<30)); err != nil {
		_ = f.Close()
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), f.Close()
}

// dockerfiles lists the Dockerfiles of a tree, relative to its root.
func dockerfiles(root string) []string {
	var out []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // skip unreadable entries
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if !d.IsDir() && (d.Name() == "Dockerfile" || strings.HasPrefix(d.Name(), "Dockerfile.") || strings.HasSuffix(d.Name(), ".Dockerfile")) {
			rel, _ := filepath.Rel(root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	return out
}

var containerTools = []containerTool{
	{
		name: "semgrep", class: "sast", image: imgSemgrep,
		command: "semgrep scan --config <p/default> --sarif --output <sarif> --metrics off --disable-version-check .",
		setup: func(cache string) (string, error) {
			// The registry pack is fetched once per measurement and used
			// offline for both variants; its checksum is recorded.
			sum, err := fetchFile("https://semgrep.dev/c/p/default", filepath.Join(cache, "default.yaml"))
			return "registry pack p/default (sha256:" + sum + ", fetched " + time.Now().UTC().Format(time.DateOnly) + ")", err
		},
		run: func(j job) invocation {
			// Semgrep prefixes rule IDs with the directories of the config
			// path; mounted at /p-default, they read p-default.<rule>.
			return invocation{mounts: []string{j.cache + ":/p-default:ro"}, argv: []string{
				"semgrep", "scan", "--config", "/p-default/default.yaml", "--sarif", "--output", out(j),
				"--metrics", "off", "--disable-version-check", "--quiet", ".",
			}}
		},
	},
	{
		name: "osv-scanner", class: "sca", image: imgOSV, format: "sarif", defaultCWE: dependencyCWE,
		command: "osv-scanner scan source -r --offline-vulnerabilities --format sarif --output <sarif> .",
		setup: func(cache string) (string, error) {
			// Download the offline databases of the ecosystems in the tree.
			// Scanning a tiny go.mod downloads the Go database; the npm
			// database comes with the lockfile below.
			seed := filepath.Join(cache, "seed")
			if err := os.MkdirAll(seed, 0o750); err != nil {
				return "", err
			}
			if err := os.WriteFile(filepath.Join(seed, "go.mod"), []byte("module seed\n\ngo 1.25\n\nrequire golang.org/x/text v0.3.0\n"), 0o600); err != nil {
				return "", err
			}
			if err := os.WriteFile(filepath.Join(seed, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/ms":{"version":"2.0.0"}}}`), 0o600); err != nil {
				return "", err
			}
			err := dockerRun(imgOSV, invocation{
				network: true, mounts: []string{cache + ":/cache"}, env: []string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/cache/db"},
				argv: []string{"scan", "source", "-r", "--offline-vulnerabilities", "--download-offline-databases", "--format", "json", "/cache/seed"},
			}, io.Discard)
			var ee *exec.ExitError
			if err != nil && (!errors.As(err, &ee) || ee.ExitCode() != 1) { // 1: vulnerabilities found
				return "", err
			}
			return "offline databases fetched " + time.Now().UTC().Format(time.DateOnly), nil
		},
		run: func(j job) invocation {
			return invocation{
				env:  []string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/cache/db"},
				argv: []string{"scan", "source", "-r", "--offline-vulnerabilities", "--format", "sarif", "--output", out(j), "."},
			}
		},
	},
	{
		name: "trivy-fs", class: "sca", image: imgTrivy, defaultCWE: dependencyCWE,
		command: "trivy fs --scanners vuln --skip-db-update --offline-scan --format sarif --output <sarif> .",
		setup:   trivyDB,
		run: func(j job) invocation {
			return invocation{argv: []string{
				"fs", "--cache-dir", "/cache", "--scanners", "vuln", "--skip-db-update", "--skip-version-check",
				"--offline-scan", "--quiet", "--format", "sarif", "--output", out(j), ".",
			}}
		},
	},
	{
		name: "gitleaks", class: "secret", image: imgGitleaks, defaultCWE: secretCWE, history: true,
		command: "gitleaks git --report-format sarif --report-path <sarif> --exit-code 0 . (vulnerable tree with history); gitleaks dir … . (secure tree)",
		run: func(j job) invocation {
			mode := "dir"
			if j.variant == "vulnerable" {
				mode = "git"
			}
			return invocation{argv: []string{mode, "--no-banner", "--report-format", "sarif", "--report-path", out(j), "--exit-code", "0", "."}}
		},
	},
	{
		name: "trufflehog", class: "secret", image: imgTrufflehog, format: "trufflehog-jsonl", defaultCWE: secretCWE, history: true,
		command: "trufflehog git file://. --json --no-update --no-verification (vulnerable tree with history); trufflehog filesystem . … (secure tree)",
		run: func(j job) invocation {
			if j.variant == "vulnerable" {
				return invocation{stdout: true, argv: []string{"git", "file://" + j.scanRoot, "--json", "--no-update", "--no-verification"}}
			}
			return invocation{stdout: true, argv: []string{"filesystem", ".", "--json", "--no-update", "--no-verification"}}
		},
	},
	{
		name: "trivy-config", class: "iac", image: imgTrivy, ruleCWE: trivyConfigCWE,
		command: "trivy config --skip-check-update --format sarif --output <sarif> .",
		setup: func(string) (string, error) {
			return "built-in checks", nil
		},
		run: func(j job) invocation {
			return invocation{argv: []string{
				"config", "--cache-dir", "/tmp/trivy", "--skip-check-update", "--skip-version-check", "--quiet",
				"--format", "sarif", "--output", out(j), ".",
			}}
		},
	},
	{
		name: "hadolint", class: "iac", image: imgHadolint, ruleCWE: hadolintCWE,
		command: "hadolint --no-fail -f sarif <every Dockerfile>",
		run: func(j job) invocation {
			return invocation{stdout: true, argv: append([]string{"hadolint", "--no-fail", "-f", "sarif"}, dockerfiles(j.scanRoot)...)}
		},
	},
	{
		name: "checkov", class: "iac", image: imgCheckov, ruleCWE: checkovCWE,
		command: "checkov -d . --skip-download -o sarif --output-file-path <dir>",
		run: func(_ job) invocation {
			return invocation{written: "results_sarif.sarif", argv: []string{
				"-d", ".", "--skip-download", "--quiet", "--compact",
				"-o", "sarif", "--output-file-path", "/out",
			}}
		},
	},
	{
		name: "zizmor", class: "ci", image: imgZizmor, ruleCWE: zizmorCWE,
		command: "zizmor --offline --format sarif .",
		run: func(_ job) invocation {
			return invocation{stdout: true, argv: []string{"--offline", "--no-progress", "--format", "sarif", "."}}
		},
	},
	{
		name: "actionlint", class: "ci", image: imgActionlint, format: "actionlint-json", ruleCWE: actionlintCWE,
		command: "actionlint -format '{{json .}}' <every workflow file>",
		run: func(j job) invocation {
			// The tree is not a Git repository, so the workflows are named.
			files, _ := filepath.Glob(filepath.Join(j.scanRoot, ".github", "workflows", "*.y*ml"))
			for i, f := range files {
				files[i], _ = filepath.Rel(j.scanRoot, f)
			}
			return invocation{stdout: true, argv: append([]string{"-format", "{{json .}}"}, files...)}
		},
	},
}

func trivyDB(cache string) (string, error) {
	mounts := []string{cache + ":/cache"}
	if err := dockerRun(imgTrivy, invocation{
		network: true, mounts: mounts,
		argv: []string{"image", "--cache-dir", "/cache", "--download-db-only", "--quiet"},
	}, io.Discard); err != nil {
		return "", err
	}
	var b strings.Builder
	if err := dockerRun(imgTrivy, invocation{mounts: mounts, argv: []string{"version", "--cache-dir", "/cache"}}, &b); err != nil {
		return "", err
	}
	for _, l := range strings.Split(b.String(), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "UpdatedAt:"); ok {
			return "vulnerability DB updated " + strings.TrimSpace(v), nil
		}
	}
	return "vulnerability DB (date unknown)", nil
}
