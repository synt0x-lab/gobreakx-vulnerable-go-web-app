# VA-AUTH-03: The API token key function ignores the algorithm (trap)

## Summary

`verifyAPIToken` parses API tokens with `jwt.ParseWithClaims` and a key
function that always returns the HMAC key, without checking
`token.Method`. Many tutorials and scanners flag this: with some JWT
libraries a token can choose its own algorithm, `alg: none` skips the
signature, and an RSA public key used as an HMAC secret lets anyone sign.

## Why it is safe

The parser gets `jwt.WithValidMethods([]string{"HS256"})`, which refuses
every token whose `alg` header is not HS256 before the key function is
called. golang-jwt also refuses `alg: none` unless the key is the special
value `jwt.UnsafeAllowNoneSignatureType`, and the service has no RSA keys to
confuse. Issuer, audience and expiry are required as well. The check is in
the options rather than in the key function, which is where reviewers often
do not look.

## Where

`internal/auth/token.go`, `verifyAPIToken`.

## Verification

Send `GET /api/v1/admin/users` with a token for user 6 that has `alg: none`,
one signed with HS256 and an empty key, and one signed with HS512: each is
answered with `401`.
