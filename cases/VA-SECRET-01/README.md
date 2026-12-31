# VA-SECRET-01: API token signing key in the source code

## Summary

API tokens are HS256 JWTs. The key that signs and verifies them is the
constant `apiTokenSigningKey`, so that tokens stay valid across restarts
and on every instance. Every deployment of the application therefore
shares one key, and it is in the repository, in every copy of the code and
in the container image.

## Impact

Anyone who has seen the source (an open-source release, a leaked
repository, a decompiled binary) signs a token for any user ID, including
the platform administrators, and has full API access to every
installation. Rotating the key needs a new release.

## Where

`internal/auth/tokenkey.go`, `apiTokenKey`, used by `newAPIToken` in
`internal/auth/apitoken.go` to sign tokens and by `verifyAPIToken` in
`internal/auth/token.go` to verify them.

## Exploitation

1. Read the key from the source code.
2. Sign an HS256 JWT with `iss` `breakpoint-events`, `aud`
   `breakpoint-events-api`, `sub` `6` (the demo administrator) and an `exp`
   in the future.
3. `GET /api/v1/admin/users` with `Authorization: Bearer <token>` returns
   `200`.

## Fix

The secure build derives the token key from the application key
`GBX_KEY` (HMAC with a purpose label), which comes from the deployment's
secret store. The key is the same on all instances of one installation,
different between installations, and can be rotated without a release.
