# VA-AUTH-01: Account enumeration through sign-in messages

## Summary

`SignIn` answers a failed attempt with one of two messages: "no account
with this e-mail address" or "wrong password". The timing is already the
same in both cases (an unknown address is checked against a dummy hash), but
the message tells the difference.

## Impact

Anyone can test a list of e-mail addresses and learn which ones have an
account. That is personal data in itself (who uses the platform) and the
first step of password spraying and targeted phishing, because the attacker
spends attempts only on real accounts.

## Where

`internal/auth/reject.go`, `rejectSignIn`, called from `SignIn` in
`internal/auth/session.go`.

## Exploitation

1. Send `POST /api/v1/session` with `{"email":"bob@example.org","password":"x"}`:
   the answer is `401` with `"wrong password"`.
2. Send the same with `nobody@example.org`: `401` with
   `"no account with this e-mail address"`.
3. Repeat step 2 with any list of addresses; every "wrong password" is a
   registered account.

## Fix

The secure build answers both cases with the same status and message,
"wrong e-mail address or password". Together with the dummy hash
comparison that already equalizes the timing, a failed sign-in no longer
reveals whether the account exists.
