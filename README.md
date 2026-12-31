# GoBreakX — insecure, vulnerable Go web app

GoBreakX is a deliberately insecure, vulnerable Go (golang) web application
for security training and SAST/DAST benchmarking, with a secure twin build
and machine-readable ground truth. Every case has an exploit test that
succeeds against the vulnerable build and fails against the secure one.

> **Warning:** the vulnerable build is insecure on purpose. Run it only on
> your own machine. It refuses to listen on anything but `127.0.0.1` unless
> told otherwise, and the Compose environment publishes its ports on
> loopback only and gives the application no internet access.

The application is **Breakpoint Events**, a multi-tenant event and
ticketing service: organizations, events with slides and confirmation
mails, tickets with payments and refunds, webhooks, CSV and partner
imports, API tokens, OpenID Connect sign-in and an admin area. The cases
are spread over all ten OWASP Top 10 (2025) categories and reach beyond the
source code: vulnerable dependencies, a secret in the Git history, a
Dockerfile and a Compose file, and GitHub Actions workflows.

## What is in a release

| File | What it is |
|---|---|
| `gobreakx-<ver>-vulnerable-src.tar.gz` | the vulnerable source tree, ready to scan: no comments, names or files point at a case |
| `gobreakx-<ver>-vulnerable-src.git.tar.gz` | the same tree with its Git history, for secret scanners |
| `gobreakx-<ver>-secure-src.tar.gz` | the secure twin: every case fixed, every trap unchanged |
| `gobreakx-<ver>-groundtruth.tar.gz` | `groundtruth.json` with file and line of each case in both trees, its JSON Schema, the match policy and OWASP Benchmark-style answer keys |
| `gobreakx-<ver>-site.tar.gz` | one description, fix diff and metadata file per case |
| `ghcr.io/synt0x-lab/gobreakx:<ver>` | the vulnerable build, with practice mode (off unless switched on) |
| `ghcr.io/synt0x-lab/gobreakx-secure:<ver>` | the secure build |

Every file is listed in `SHA256SUMS`, which is signed with cosign
(keyless); the images are signed by digest and carry a CycloneDX SBOM
attestation. [RELEASING.md](RELEASING.md) shows how to verify both.

## Practice: find the cases yourself

Practice mode adds a page that tracks which cases you have found, with three
levels of hints for each and a link to its full description. It is off
unless `GBX_PRACTICE=1` is set, so a scanner never sees it.

Requirements: Docker with Compose, Go 1.27 and
[Task](https://taskfile.dev) 3.54.

```sh
git clone https://github.com/synt0x-lab/gobreakx-vulnerable-go-web-app
cd gobreakx-vulnerable-go-web-app
task env:up PRACTICE=1   # builds and starts the environment, prints the reset token
```

Then open <http://localhost:8080/practice>. The environment holds demo
data in memory only; `task practice:reset TOKEN=<token>` restores it,
`task env:down` stops everything.

To pull the released image instead of building it:
`task env:up PRACTICE=1 IMAGE=ghcr.io/synt0x-lab/gobreakx:<ver>`.

Demo accounts (password `breakpoint-demo`): `olivia@example.org` (owner),
`alice@example.org` (organizer), `sam@example.org` (speaker),
`bob@example.org` (attendee).

## Benchmark: measure a scanner

1. Scan `gobreakx-<ver>-vulnerable-src.tar.gz` and
   `gobreakx-<ver>-secure-src.tar.gz` (or, for a DAST tool, the running
   vulnerable and secure builds) with the same configuration. The secure
   build answers only for the host in `GBX_BASE_URL` (`localhost` by
   default) and refuses any other with `421`: for a DAST tool, set it in
   both builds to the address the tool uses, as
   [tools/bench-dast.compose.yaml](tools/bench-dast.compose.yaml) does.
2. Score the reports against the ground truth:

   ```sh
   go run -C tools ./gbx-score \
     -gt gobreakx-<ver>-groundtruth.tar.gz -runs runs.json \
     -out results.json -md results.md
   ```

   `runs.json` names the tool, its class (`sast`, `dast`, `sca`,
   `secret`, `iac` or `ci`) and one report per variant; `gbx-score` reads
   SARIF 2.1.0, ZAP's JSON report and the JSON output of Nuclei,
   TruffleHog and actionlint. A tool built from add-ons may list them
   (`addons`: id, version, status); `gbx-score` copies the list into the
   results unchanged. The maintainer's ZAP runs record the add-ons of the
   scanning instance there.

A finding hits a case when it is on the case's file within two lines (a
dependency finding: on the module it names) and carries one of the case's
accepted CWEs. A finding on the secure tree, or on a trap, is a false
positive. `MATCH-POLICY.md` in the ground truth has the full rules, and
`results.schema.json` describes the output. Each tool is scored on the
cases its class can detect.

The maintainer's own measurement runs sixteen pinned tools:

```sh
task export        # dist/release/*.tar.gz
task bench         # gosec, Opengrep, Semgrep, CodeQL, govulncheck, osv-scanner,
                   # Trivy, gitleaks, TruffleHog, hadolint, Checkov, zizmor, actionlint
task bench:dast    # ZAP and Nuclei against both builds in the Compose environment
task score         # bench/out/gobreakx-results-<ver>-<date>.{json,md}
```

Reviewed findings that hit no case and are not a weakness are listed with
their reason in [bench/known-noise.yaml](bench/known-noise.yaml).

## How it is built

- One code base, two builds: variant files carry the `secure` build tag
  (`x_vuln.go` and `x_secure.go`), other files `name.vuln.ext` and
  `name.secure.ext`.
- Each case lives in [cases/](cases/README.md)`/<id>/`: `case.yaml` (CWE,
  OWASP, ASVS, difficulty, the tool classes that can detect it, hints),
  `README.md` (summary, impact, location, exploitation, fix) and
  `exploit_test.go`. Marker comments (`// gbx:<id> <role>`) locate it in
  the code.
- `tools/gbx-export` builds the two clean trees, strips the markers,
  resolves them into the ground truth, generates the Git history and checks
  that nothing in the exported trees gives a case away.
- `tools/gbx-score` scores scanner reports; `tools/gbx-bench` runs the
  pinned scanners.

Development needs Go 1.27, Docker with Compose, Task 3.54, golangci-lint
2.15, and Node.js 26 with pnpm 12 for the frontend.

```sh
task db:up             # MySQL on 127.0.0.1:3316
task run               # vulnerable build on http://127.0.0.1:8080
task run TAGS=secure   # secure build
task lint test test:cases
```

## Contributing, security, licence

New cases are welcome: [CONTRIBUTING.md](CONTRIBUTING.md). A weakness
nobody planted is a contribution too. Problems with GoBreakX's own tooling,
the secure build or the release are security issues:
[SECURITY.md](SECURITY.md).

Apache License 2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)).
