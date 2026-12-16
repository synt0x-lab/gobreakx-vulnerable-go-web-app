# VA-EXC-01: A broken preview token shows unpublished events

## Summary

The public page `/e/{org}/{slug}` shows published events. Organizers can
share a draft with a preview link that carries an HMAC token
(`?preview=<hex>`). `draftHidden` returns an error when the token is not
hexadecimal. The caller, `visible`, logs that error and shows the page: the
error path ends in "allowed".

## Impact

Anyone reads unpublished events by adding `?preview=zz` to their public
URL, which is easy to guess from the organization and a likely title.
Drafts are often confidential: unannounced speakers, sponsors, a venue
under negotiation, prices. Here the second organization's draft budget
review is readable too.

## Where

`internal/events/visible.go`, `visible`, which calls `draftHidden` in
`internal/events/preview.go`; used by `Page` in `internal/events/public.go`.

## Exploitation

1. `GET /e/breakpoint/speaker-dinner` answers `404`: it is a draft.
2. `GET /e/breakpoint/speaker-dinner?preview=zz` answers `200` with the page.

## Fix

In the secure build an error in the check hides the page, like a wrong
token does. A security check that cannot reach a decision must deny; in Go
that means the `err != nil` branch of an authorization check returns the
denial, never falls through to the allowed path.
