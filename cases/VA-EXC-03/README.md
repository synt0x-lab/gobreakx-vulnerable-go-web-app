# VA-EXC-03: The CSV event import reads uploads of any size into memory

## Summary

`POST /api/v1/orgs/{org}/events/bulk` creates events from a CSV file. The
handler reads the whole body with `io.ReadAll(r.Body)` before it parses
anything. Nothing limits the size: neither the handler nor the server, and
the importer accepts at most 500 lines only after it has read everything.

## Impact

An organizer account (or anyone who took one over) sends a few uploads of
hundreds of megabytes in parallel; the server holds each in memory and the
process runs out of memory and is killed. Every other user of the platform
loses the service. JSON endpoints are bounded by the common decoder, which
makes this upload path easy to overlook.

## Where

`internal/events/upload.go`, `readUpload`, called by `BulkCreateEvents` in
`internal/events/bulk.go`.

## Exploitation

1. Sign in as an organizer (`alice@example.org`).
2. `POST /api/v1/orgs/breakpoint/events/bulk` with `Content-Type: text/csv`
   and a body of 64 MiB: the server reads it all and then answers `400`.
3. Repeat with larger bodies and in parallel until the container's memory
   limit is reached.

## Fix

The secure build wraps the body in `http.MaxBytesReader` with a 1 MiB
limit and answers `413` when it is exceeded, before more than the limit is
read. Every body that is read into memory needs an upper bound that fits
what the endpoint can process.
