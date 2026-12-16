# VA-SECRET-03: Signing key in a test fixture (trap)

## Summary

`internal/auth/testdata/other-installation.env` contains a line
`GBX_KEY=` followed by a random 43-character value, in the format of the
application's real key setting. Secret scanners report it as a leaked
key.

## Why it is safe

The value was generated for this fixture and belongs to no deployment.
Only the unit test `TestTokenFromOtherInstallation` reads it, to sign a
token "from another installation" and check that it is rejected; the file
is under `testdata/`, which the Go tool never builds into a binary, and
the container image has no copy of it. The application's own key comes
from the environment of the deployment.

A finding here is still worth a look by a human, since a real key in a
fixture would be a leak. The fixture's comment says what it is, and its
only reader is a test.

## Where

`internal/auth/testdata/other-installation.env`, read by
`internal/auth/token_test.go`.

## Verification

Sign an API token with the fixture key, both directly and derived the way
the application derives its token key (HMAC-SHA256 with the label
`api-token`), and call `GET /api/v1/me` with it. Both answers are `401`.
