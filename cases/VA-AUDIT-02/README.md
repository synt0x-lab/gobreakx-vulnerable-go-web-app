# VA-AUDIT-02: Credentials in the access log

## Summary

The access log middleware writes one line per request. To help debug
client integrations it includes the full URL and all request headers,
which carry the `Authorization: Bearer` API token and the `Cookie` header
with the session token.

## Impact

Logs are copied to log collectors, shown in dashboards and read by more
people than the database. Anyone with access to them gets working API
tokens (valid for 30 days) and session tokens, and can act as those users,
including organizers and administrators.

## Where

`internal/app/accesslog.go`, `accessLog`, the outermost but one middleware
in `internal/app/app.go`.

## Exploitation

1. Sign in and create an API token with `POST /api/v1/tokens`.
2. Use the token: `GET /api/v1/me` with `Authorization: Bearer <token>`.
3. The access log line of that request contains
   `headers="map[Authorization:[Bearer <token>] ...]"`; the token can be
   copied from the log and used.

## Fix

The secure build logs only the method, the path without the query string,
the status and the duration. Headers and query strings are left out, as
they are where credentials and tokens travel. If a header is ever needed
in the log, it should be logged by name from an allowlist, never the whole
header map.
