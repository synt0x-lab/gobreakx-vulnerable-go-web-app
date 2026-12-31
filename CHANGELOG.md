# Changelog

All notable changes to GoBreakX are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/). A case ID is never
reused; a retired case keeps its ID and says in which version it was
retired.

## [Unreleased]

- Results: a signed measurement is now published as a release of its own,
  `results-<version>-<date>`. Up to v0.1.7 it is in the measured release.
- Measurement: Nuclei runs with `-no-mhe`, so a network error of one template
  cannot shorten a scan, and the measurement stops if a scan does not run to
  its end. The set of templates is unchanged.

## [0.1.8] - 2026-12-31

- Fixed in both builds: the address filter for outbound requests now also
  refuses special-purpose networks, such as reserved and documentation
  ranges and IPv6 transition addresses.
- Secure build: a password reset now ends the user's sessions and makes the
  user's API tokens and other reset links invalid. API tokens issued by an
  earlier version are no longer accepted; create new ones.
- Secure build: the application now answers only for the host in
  `GBX_BASE_URL`, on any port, and refuses every other host with `421`;
  `localhost`, `127.0.0.1` and `[::1]` count as the same host. Set it to the
  address that browsers use, with a non-ASCII host name in its `xn--` form;
  the application does not start with an invalid one. A reverse proxy must
  pass on the original `Host`, and health probes must send it.
  `GBX_OIDC_REDIRECT_URL` must use the same host, and so must
  `GBX_OIDC_ISSUER` if `GBX_OIDC_UPSTREAM` is set.
- Measurement: ZAP and Nuclei now run with `http://app:8080` as the public
  URL of both builds, and the measurement stops if a build does not answer
  them there.
- The cases, their markers and the scoring are unchanged. Some line numbers
  in the ground truth moved with the code.

## [0.1.7] - 2026-12-24

- Fixed in both builds: the API's JSON responses, slide downloads, the
  ticket sales report and the backup files are now sent with
  `Cache-Control: no-store`. Before, a browser could keep them on disk,
  including the administrators' backup with its password hashes. The public
  event list is still cached with its ETag. This was a mistake of ours,
  not one of the cases.
- The cases, their markers and the scoring are unchanged. Some line numbers
  in the ground truth moved with the code.
- Comments and documents no longer refer to internal documents that are not
  in this repository.

## [0.1.6] - 2026-12-22

The application, the trees and the cases are unchanged from 0.1.5; the
ground truth differs only in its version and commit and in
`MATCH-POLICY.md`, which gains a section. Scope, matching and metrics are
unchanged.

- Results: for gosec, CodeQL, ZAP and Nuclei the results file says whether the
  tool claims each case's primary CWE in the configuration that ran, and
  whether it found the case. The claims come from the signed RuleMapX release
  0.1.0, from the file of the measured version. New optional fields of
  `results.schema.json`: `tools[].claims`, `cases[].claim` and `claim` on a
  finding (schema version stays 1). They are not part of the score, and a
  claim is not a general promise: for Nuclei the results count the claiming
  templates that are for a single CVE or CNVD entry.
- Measurement: Nuclei now runs the template sets it is documented to run.
  The templates were mounted outside the engine's own directory, where it
  refused 262 templates with payload files and did not apply the templates'
  ignore list: it loaded 11379 default and 57 DAST templates instead of
  11586 and 54. A scan that loads another number now stops the measurement.
  The published Nuclei numbers up to 0.1.5 come from the old set. A local
  run on the released 0.1.5 gave the same outcome for every case; only the
  further findings of `time-based-sqli`, a template on the ignore list, on
  VA-SQLI-01 and VA-SQLI-02 are gone.
- Measurement: the CWEs that gosec 2.30.0 leaves out of its reports (G116,
  G121, G710) come from RuleMapX instead of a hand-kept table; the values are
  the same.
- The published results up to 0.1.5 stay as they are and carry no claims.

## [0.1.5] - 2026-12-22

- Measurement: ZAP runs with `-silent`, so `zap-api-scan.py` no longer
  tries to update the image's add-ons or to install `pscanrulesBeta`; the
  pinned image digest now pins ZAP's rules on any network. A hook reads
  the add-ons of the scanning ZAP instance from its API, and the results
  file records them: `tools[].addons`, id, version and status of each, an
  optional field of `results.schema.json` (schema version stays 1).
  A measurement stops if the list cannot be read.
- The published 0.1.2 and 0.1.3 results stay as they are and carry no
  add-on list. Their ZAP add-on versions are known by inference, not
  recorded: the scans ran on the internal Compose network without
  internet, where `-addonupdate` and `-addoninstall pscanrulesBeta` fail,
  so the image's own add-ons were used (`ascanrules` 84, `pscanrules` 79,
  `domxss` 24; no `pscanrulesBeta`). With the same image and
  `--network none` the update failed in exactly that way, but ZAP's report
  does not name the add-ons, so this is not proven for those runs.

## [0.1.4] - 2026-12-21

- Measurement: gosec 2.30.0 reports G116, G121 and G710 without a CWE,
  because its CWE list lacks the IDs its own rule table names (838, 346,
  601). The gosec run now supplies them as a rule map bound to that
  version. The published 0.1.2 and 0.1.3 numbers stand: gosec reported
  none of the three rules in either measurement.

## [0.1.3] - 2026-12-19

Fixes a weakness in the secure build and a trap that was not safe, both in
the slide storage, and completes the site package's fix diffs. No tool
reported either slide location in the 0.1.2 results (TN in every column),
so their numbers stand; the 0.1.2 ground truth is wrong for these two cases
and the secure tree of 0.1.2 is not secure at VA-TRAV-01.

- VA-TRAV-01: the secure build opened the slide through an `os.Root` on
  the whole slide directory, so a name such as `../5/deck.md`, which
  `path.Join` turns into `5/deck.md` inside the root, served another
  event's deck, also another organization's, through the URL of an event
  of the caller's own (`..%2F5%2Fdeck.md`). The secure build now accepts a
  single file name only and opens it through a root on the event's own
  folder. The exploit tests add the cross-event read; the description and
  fix diff show the corrected fix.
- VA-TRAV-03 (trap): the upload wrote through the same root on the whole
  slide directory, so a speaker could overwrite another event's decks with
  the name `../<event>/<file>`; the trap was not safe in either build. The
  upload now writes through a root on the event's own folder, with the
  user-chosen name still unvalidated, so the case stays a trap. Its exploit
  test adds the cross-event name; the description, summary and solution
  hint say why the root must be the event's folder.
- Site package: a case's fix diff covered only the files holding its
  locations, so VA-SSRF-02's diff was empty (the fix is the guarded client
  in `internal/webhooks/client.go`) and VA-DEP-01's and VA-DEP-03's lacked
  `go.sum`. A case can now name such files in `fix_files` (author field,
  neither scored nor in the ground truth), and the export fails when a
  file that differs between the trees belongs to no case's fix diff, or a
  `fix_files` entry does not differ.

## [0.1.2] - 2026-12-16

Both images are built with Go 1.27.5. The cases and their ground truth are
unchanged from 0.1.1; the ground truth differs only in its version and
commit, and in the commit of the generated Git history that VA-SECRET-02
names, whose hash follows the exported tree.

- Go 1.27.5 for the images and CI: 1.27.4 is affected by six
  standard-library advisories (GO-2026-7037, -7038, -7039, -7049, -7051,
  -7052; net/http, encoding/json, mime/multipart), which the 0.1.0 and
  0.1.1 images, the secure one included, carry. The CI setup pins the exact
  release instead of resolving `go 1.27` from go.mod, so the measurement
  judges the standard library by the release the images use. The secure
  production Dockerfile of VA-IAC-01 pins the same image.
- `bench/known-noise.yaml` lists the six advisories for govulncheck: they
  were the unreviewed findings of the 0.1.1 results.
- The results workflow removes setup-go's problem matcher before the
  scanners run, so scanner diagnostics about the measured tree (osv-scanner's
  call analysis without network) no longer appear as error annotations.
- CI installs golangci-lint 2.16.0, the version `task tools:check`
  requires; it installed 2.15.0.
- Measurement: the DAST bench waits for the application to answer through
  the edge proxy instead of `docker compose up --wait`, which some Compose
  releases fail for services without a healthcheck (the results workflow
  stopped there on GitHub's runner).
- `bench/tool-review.yaml` records osv-scanner's "Failed to run code
  analysis" message: without network its call analysis cannot download the
  modules, but its SARIF report is the same with and without it, so the
  result, including the false positive on the trap VA-DEP-02, stands.

## [0.1.1] - 2026-12-16

The application, the vulnerable and secure trees, the cases and their
ground truth are unchanged from 0.1.0; the ground truth differs only in
its version and commit. This release adds the cases' links to the site and
the way measurements are run and published.

- Case links: 32 of the 53 cases name the synt0x.com concepts they are
  about or cannot be understood without (`links.concepts`, at most three),
  and the JWT and OAuth/OIDC review checks that would catch them, or that
  a trap meets (`links.checks`). The other cases have none; `links.articles`
  stays empty. The links are in the site package only. The exporter now
  accepts check IDs as the site spells them (`JWT-07`); it required
  lowercase slugs for every link.
- Corrected the impact of two cases: in VA-IAC-01 and VA-SECRET-02 the
  leaked application key signs entry codes and draft preview links, not
  API tokens (those are signed with the key of VA-SECRET-01).
- Measurement: the DAST bench gives Nuclei values for the API's optional
  query parameters. Its OpenAPI input dropped them, so its DAST templates
  never reached the injection points of VA-SQLI-01 and VA-SQLI-02. Its
  two SQL injection templates, which carry no CWE, map to CWE-89.
  `bench/tool-review.yaml` records this check and why TruffleHog finds
  none of the planted secrets and ZAP finds few of the DAST cases.
- Results workflow (`.github/workflows/results.yml`): the maintainer starts
  it from `main` for a published version. It measures the release files
  and images after verifying the release workflow's signatures, and after
  an approval signs the results file with its own keyless signature and
  attaches it to the release (RELEASING.md, "Verifying a results file").
  New tasks: `results:fetch`, `results:verify`, and `bench:dast
  IMAGES=...` for the released images.
- The first published measurement belongs to this version: its results
  file is attached to the release by the results workflow.

## [0.1.0] - 2026-12-16

First release: Breakpoint Events, a multi-tenant event and ticketing web
application in Go, built twice from one code base.

- 53 cases: 40 real weaknesses and 13 traps across all ten OWASP Top 10
  (2025) categories, from source code, dependencies, secrets in the Git
  history, the Dockerfile and Compose file to GitHub Actions workflows.
  Each case has CWE, OWASP and ASVS references, a description with the fix
  and an exploit test that succeeds against the vulnerable build and fails
  against the secure one.
- Release files: the vulnerable source tree (also with its Git history),
  the secure source tree, the ground truth with the match policy and
  OWASP Benchmark-style answer keys, and the site package with one
  description and fix diff per case. Two container images: the vulnerable
  build with practice mode (off unless `GBX_PRACTICE=1`) and the secure
  build.
- Scoring: `gbx-score` scores SARIF, ZAP, Nuclei, TruffleHog and
  actionlint reports against the ground truth; results follow
  `results.schema.json`.
