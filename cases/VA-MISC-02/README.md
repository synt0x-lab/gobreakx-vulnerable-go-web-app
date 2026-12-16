# VA-MISC-02: Session cookie without HttpOnly and Secure

## Summary

Signing in sets the `session` cookie without the `HttpOnly` and `Secure`
attributes. The comment in the code says the web app reads the cookie to
know whether a session exists, but it never does: it calls `/api/v1/me`.

## Impact

Any script that runs in the application's origin, for example through a
cross-site scripting bug, can read the session token from
`document.cookie` and send it elsewhere; the attacker then uses the session
from their own browser until it expires (12 hours). Without `Secure`, the
cookie is also sent over plain HTTP, where anyone on the network path can
read it.

## Where

`internal/auth/cookie.go`, `sessionCookie`, used by `startSession`
(`internal/auth/auth.go`) after a successful sign-in and by `SignOut`.

## Exploitation

1. Sign in with `POST /api/v1/session` and a JSON body with `email` and
   `password` of any account.
2. Read the `Set-Cookie` header of the response: it has `Path`, `Max-Age`
   and `SameSite=Lax`, but neither `HttpOnly` nor `Secure`.
3. In the browser's developer console on the application,
   `document.cookie` shows the session token.

## Fix

The secure build sets `HttpOnly: true` and `Secure: true` on the cookie.
Scripts can no longer read it, and browsers send it only over HTTPS (and to
`localhost`). The web app does not need to read the cookie; it asks
`/api/v1/me` who is signed in.
