# VA-CSRF-01: A GET link cancels tickets

## Summary

The confirmation mail ends with "Cannot come? Cancel your ticket:
`/t/{id}/cancel`". The handler behind the link cancels the ticket right
away, using the session cookie, and redirects to the ticket list. The
application's other defenses against cross-site requests do not apply:
`http.CrossOriginProtection` lets the safe methods GET, HEAD and OPTIONS
through, and a `SameSite=Lax` cookie is sent with top-level GET navigation
from other sites.

## Impact

Any web page, forum post or e-mail that the attendee opens can cancel
their tickets: a link, `window.location` or a redirect is enough, and the
ticket IDs are small sequential numbers. A sold-out event can be emptied
for a competitor's benefit, and an attendee may only find out at the door.

## Where

`internal/tickets/cancellink.go`, `CancelLink`, which calls `cancel` in
`internal/tickets/cancel.go`.

## Exploitation

1. Sign in as `bob@example.org` (he owns ticket 1).
2. Open a page on another site that links or redirects to
   `http://localhost:8080/t/1/cancel`, and follow it.
3. Ticket 1 is now cancelled.

## Fix

In the secure build the link changes nothing: it opens the ticket list,
which asks for confirmation and cancels with
`DELETE /api/v1/tickets/{id}`. That request is covered by
`CrossOriginProtection`, which refuses it when the browser marks it as
coming from another site. State-changing actions must never be reachable
with a safe HTTP method.
