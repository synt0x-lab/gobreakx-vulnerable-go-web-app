# VA-JWT-02: SSO ID tokens for any application are accepted as API tokens

## Summary

When a bearer token is not one of the application's own API tokens,
`verifySSOToken` tries it as an OpenID Connect ID token from the configured
identity provider, so scripts can reuse the token of the user's SSO
sign-in. The verifier checks the provider's signature and the issuer, but
`bearerConfig` turns off the audience (`aud`) and expiry (`exp`) checks.

## Impact

An identity provider issues ID tokens to every application that uses it,
all signed with the same keys. Any of those applications, its operators,
or whoever steals tokens from it (logs, browser history, a compromised
partner) can replay its users' ID tokens here and act as those users, and
because expiry is not checked, a token leaked once works forever. With a
shared company or social provider, that can be many applications.

## Where

`internal/auth/bearer.go`, `bearerConfig`, used by `verifySSOToken` in
`internal/auth/oidc.go`, which `authenticate` in `internal/auth/auth.go`
calls for bearer tokens.

## Exploitation

1. Obtain an ID token for a user from another application that uses the
   same provider (its `aud` names that application).
2. Send it as `Authorization: Bearer <token>` to `GET /api/v1/me`, even
   after it has expired: the answer is the user's profile.

## Fix

The secure build verifies bearer ID tokens with `oidc.Config{ClientID:
...}`, which requires this application's client ID in `aud` and a valid
`exp`. A token's signature only proves who issued it; the audience, the
expiry and the token type must be checked before it is accepted.
