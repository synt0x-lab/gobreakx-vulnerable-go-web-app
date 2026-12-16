# VA-CORS-01: CORS reflects any origin with credentials

## Summary

To let organizers' own web sites call the API from the browser, a middleware
copies the request's `Origin` header into `Access-Control-Allow-Origin` and
adds `Access-Control-Allow-Credentials: true`, for every origin.

## Impact

A web page on any site that a signed-in user visits can call the API with
the user's session cookie and read the answers: name, e-mail address,
memberships, tickets, and for organizers the attendee lists. Cookie
`SameSite=Lax` does not help here when the attacker's page is on a sibling
subdomain, which counts as the same site; and the reflected header is still
the root cause. Changing requests are blocked by the cross-origin
protection, so the impact is reading data.

## Where

`internal/app/cors.go`, `cors`, part of the middleware chain in
`internal/app/app.go`.

## Exploitation

1. Send `GET /api/v1/me` with the session cookie of a signed-in user and
   `Origin: https://attacker.example`.
2. The answer contains `Access-Control-Allow-Origin: https://attacker.example`
   and `Access-Control-Allow-Credentials: true`: a browser would let a
   script on that origin read the JSON body.

## Fix

The web app is served from the same origin as the API, so the secure build
sends no CORS headers at all. Browsers then refuse to give the response to
scripts on other origins. If other sites ever need read access, the
standard pattern is a fixed allowlist of origins, and never credentials for
an origin that is not on it.
