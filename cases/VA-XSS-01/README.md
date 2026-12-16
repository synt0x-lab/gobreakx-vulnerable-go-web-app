# VA-XSS-01: Stored HTML injection on the public event page

## Summary

Organizers write event descriptions in Markdown. The public page
`/e/{org}/{slug}` renders it with goldmark configured with
`html.WithUnsafe()`, "so that organizers can embed a sign-up form or a
video", and casts the result to `template.HTML`. `html/template` escapes
every other value, but trusts a `template.HTML` as it is.

## Impact

Whoever can edit an event (an organizer, or anyone who has taken over an
organizer account) puts arbitrary HTML on a public page that the
organization shares on social media. The application sends a strict
Content-Security-Policy that blocks inline scripts and event handlers in
browsers that enforce it, so the injection does not run script there; it
still allows fake sign-in or payment forms, links and redirects through
`<meta http-equiv="refresh">`. The weakness is the missing output
encoding; the CSP is a second line of defense that can be loosened by a
later change or is missing in older clients.

## Where

`internal/events/public.go`, `Page`, and `renderMarkdown` in
`internal/events/markdown.go`. The description is stored by `CreateEvent`
and `UpdateEvent` without changes.

## Exploitation

1. Sign in as `alice@example.org` (organizer).
2. Update an event (`PUT /api/v1/orgs/breakpoint/events/1`) with a
   `summary` that contains `<img src=x onerror=alert(document.domain)>`.
3. Open `/e/breakpoint/go-fuzzing` without signing in: the element is in
   the HTML exactly as written.

## Fix

The secure build uses goldmark's defaults: raw HTML in the Markdown source
is replaced with a comment, and links with dangerous schemes are dropped.
Only then is the output marked as `template.HTML`. The standard rule is
that a value is cast to `template.HTML` only after it has been produced by
a renderer or sanitizer that guarantees safe HTML; if raw HTML must be
allowed, it goes through an allowlist sanitizer first.
