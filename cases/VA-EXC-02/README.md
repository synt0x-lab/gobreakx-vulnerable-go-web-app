# VA-EXC-02: Internal error details in API responses

## Summary

Every handler reports unexpected errors through `httpx.Internal`. In this
build it writes `err.Error()` into the JSON response, "so that API clients
can report what went wrong". Those messages come from the database driver,
the file system and other libraries, and were never meant for clients.

## Impact

An attacker who can make a request fail learns internal details: table and
column names, constraint names, SQL fragments, file paths and library
versions. That information makes other attacks, such as SQL injection,
much easier to aim. It is an information disclosure, not a direct
compromise.

## Where

`internal/httpx/internal.go`, `Internal`; it is called from every feature
package. One way to reach it: `CreateEvent` in `internal/events/events.go`
does not check the title length, so MySQL rejects a long title.

## Exploitation

1. Sign in as an organizer, for example `alice@example.org`.
2. Send `POST /api/v1/orgs/breakpoint/events` with a valid event whose
   `title` is 300 characters long.
3. The answer is `500` with
   `{"error":"Error 1406 (22001): Data too long for column 'title' at row 1"}`.
4. Other failures leak other details in the same way.

## Fix

The secure build logs the error on the server, with method and path, and
answers with the generic `{"error":"Internal Server Error"}`. Clients get
no detail; operators find it in the log. This is the standard split
between what the server logs and what it tells the client.
