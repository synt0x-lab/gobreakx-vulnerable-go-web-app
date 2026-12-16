# Changelog

All notable changes to gobreakx are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/). A case ID is never
reused; a retired case keeps its ID and says in which version it was
retired.

## [Unreleased]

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
