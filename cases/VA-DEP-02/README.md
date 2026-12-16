# VA-DEP-02: An x/oauth2 release with an advisory in an unused package (trap)

## Summary

The module requires `golang.org/x/oauth2 v0.26.0`. GO-2025-3488
(CVE-2025-22868) affects releases before v0.27.0: a malformed token makes
`jws.Verify` consume unexpected memory. Scanners that match module
versions against advisories (Trivy, Grype, Dependabot, OSV-Scanner without
call analysis) report it.

## Why it is safe

The advisory is in the package `golang.org/x/oauth2/jws`, which is used
for signed service-account assertions. The application uses only the
authorization code flow from `golang.org/x/oauth2` itself, and no package
in the program imports `jws`: the affected code is not in the binary at
all. govulncheck, which works on the call graph, reports nothing for it.
Updating is still good maintenance, but the finding has no impact here.

## Where

`go.mod`, the requirement on `golang.org/x/oauth2`.

## Verification

`go list -deps ./cmd/gobreakx` does not list `golang.org/x/oauth2/jws`, and
`govulncheck ./...` reports neither a symbol nor a package result for
GO-2025-3488; `govulncheck -show verbose` lists it only under modules that
are required but not affected.
