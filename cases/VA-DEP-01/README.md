# VA-DEP-01: A jwt release with unbounded header parsing

## Summary

The module requires `github.com/golang-jwt/jwt/v5 v5.2.1`. Releases before
v5.2.2 split a token on every `.` before checking that it has exactly three
parts (GO-2025-3553, CVE-2025-30204), so a token with many dots allocates
a slice element per dot. The API token check passes every
`Authorization: Bearer` value to `jwt.ParseWithClaims`, which reaches the
affected `Parser.ParseUnverified`, without signing in first.

## Impact

Anyone can send requests whose bearer token is up to the server's header
limit (1 MiB by default) of dots. Each makes the server allocate many times
that in memory before the token is refused; enough parallel requests slow
the server down or exhaust the container's memory. The weakness is in a
dependency: the application's own code is correct.

## Where

`go.mod`, the requirement on `github.com/golang-jwt/jwt/v5`; the call path
starts in `verifyAPIToken` in `internal/auth/token.go`.

## Exploitation

1. Run `govulncheck ./...` on the tree: it reports GO-2025-3553 with the
   call path through `verifyAPIToken`.
2. Send `GET /api/v1/me` with `Authorization: Bearer ` followed by 500,000
   dots, many times in parallel, and watch the server's memory.

## Fix

The secure tree requires v5.3.1, which checks the number of parts before
splitting. Dependencies need a known update policy and an SCA check in CI
that fails on reachable advisories; `govulncheck` reports whether the
affected function is actually called.
