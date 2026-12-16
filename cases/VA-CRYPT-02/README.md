# VA-CRYPT-02: Predictable password-reset codes

## Summary

`newResetToken` creates the code of a password-reset link with
`rand.New(rand.NewSource(now.Unix()))` from `math/rand`, and formats two
`Uint32` values as 16 hex digits. The generator is deterministic: the same
seed gives the same code, and the seed is the current second.

## Impact

Anyone can request a reset for any account and, knowing roughly when, try
the few codes that the seconds around the request produce. A matching code
sets a new password without access to the victim's mailbox, which is a full
account takeover. Organizer and owner accounts control events, attendee
data and webhooks.

## Where

`internal/auth/resettoken.go`, `newResetToken`, called from
`RequestPasswordReset` in `internal/auth/reset.go`.

## Exploitation

1. Request a password reset for the target account with
   `POST /api/v1/password-reset`, noting the time.
2. Compute the code `math/rand` gives for each second close to that time.
3. Submit the candidates to `POST /api/v1/password-reset/confirm` with a
   new password; one of them is accepted.

## Fix

The secure build creates the code from 32 bytes of `crypto/rand`, encoded
as base64url (256 bits). Nothing about it can be derived from the time or
from earlier codes. Values that must not be guessed (reset codes, session
tokens, API keys) come from `crypto/rand`; `math/rand` and `math/rand/v2`
are for simulations and shuffling, not for secrets.
