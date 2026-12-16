# VA-DEP-03: An old go-jose release under the OIDC sign-in

## Summary

The module requires `github.com/coreos/go-oidc/v3 v3.12.0`, and with it
the indirect dependency `github.com/go-jose/go-jose/v4 v4.0.4`. go-jose is
the library that parses and verifies the ID token in every OIDC sign-in.
Releases before v4.1.6 are affected by several advisories, among them
stack exhaustion on deeply nested JSON (GO-2026-6812, GO-2026-6813), a
panic in JWE decryption (GO-2026-4945), excessive CPU use on crafted RSA
keys in a JWK (GO-2026-6810) and memory use when parsing compact tokens
with many dots (GO-2025-3485).

## Impact

The OIDC callback calls `IDTokenVerifier.Verify`, which reaches the
affected functions. Whoever controls what the identity provider returns
(a compromised or malicious provider, or a man in the middle where the
provider connection is not protected) can crash or stall the server
during sign-in. The module does not appear in any import statement, so
reviews of the application's own code do not find it.

## Where

`go.mod`, the indirect requirement on `github.com/go-jose/go-jose/v4`; the
call path starts in `oidcCallback` in `internal/auth/oidc.go`.

## Exploitation

1. Run `govulncheck ./...` on the tree: it reports the go-jose advisories
   with call paths from `oidcCallback`.
2. Point the OIDC configuration at a provider that answers the token
   request with an ID token whose header is deeply nested JSON: the
   sign-in request crashes the server.

## Fix

The secure tree uses go-oidc v3.21.0 and go-jose v4.1.6. Indirect
dependencies need the same update policy as direct ones: `go list -m -u
all` and an SCA check on the whole module graph show them.
