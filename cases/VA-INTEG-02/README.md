# VA-INTEG-02: Entry codes are checked by a helper that hides the comparison (trap)

## Summary

An entry code is the ticket ID and a MAC over it (`1.<base64url MAC>`).
`VerifyCheckinCode` checks it with `compareSig(code[i+1:], mac(...))`. A
reviewer who reads only the call site sees two strings compared by a small
helper, and the usual implementation of such a helper is `a == b`, which
stops at the first differing byte: measuring the answer time could then
reveal a valid MAC byte by byte.

## Why it is safe

`compareSig` is `hmac.Equal([]byte(a), []byte(b))`, which compares every
byte of equal-length inputs and takes the same time whatever they contain.
For inputs of different length it returns at once, which reveals only the
length, and the length of the MAC is public anyway. The MAC itself is
HMAC-SHA256 with a key derived from the server's secret, so codes cannot
be computed for other tickets either.

## Where

`internal/auth/mac.go`, `compareSig`, called from `VerifyCheckinCode` in
`internal/auth/token.go` and from the OIDC state check.

## Verification

Take Bob's code and send variants to `POST /api/v1/orgs/breakpoint/checkin`:
a changed last character, a shortened MAC, an empty MAC, or the MAC with
another ticket's ID. Each is refused.
