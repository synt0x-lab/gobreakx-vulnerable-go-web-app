# VA-AUTH-02: Session fixation at sign-in

## Summary

When a sign-in request already carries a `session` cookie of at least 16
characters, the server creates the new session under that same ID instead
of a fresh random one. The comment says this keeps open tabs signed in. The
ID of a signed-in session is therefore whatever the browser sent before
sign-in.

## Impact

An attacker who can set a cookie in the victim's browser (a sibling
subdomain, a cookie-injection bug, a shared computer) chooses an ID, waits
for the victim to sign in, and then uses the same ID: the attacker is
signed in as the victim, without knowing the password, for as long as the
session lasts.

## Where

`internal/auth/sessionid.go`, `sessionToken`, called by `startSession` in
`internal/auth/auth.go` for both password and single sign-on.

## Exploitation

1. Choose an ID, for example `attacker-chosen-session-id-0001`.
2. Get the victim's browser to send `Cookie: session=attacker-chosen-session-id-0001`.
3. The victim signs in; the answer sets the same cookie value.
4. Send `GET /api/v1/me` with that cookie: the answer is the victim's account.

## Fix

The secure build always generates a new random session ID at sign-in and
deletes any session the browser had before. A session ID that existed
before authentication must never become an authenticated session.
