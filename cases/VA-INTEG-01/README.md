# VA-INTEG-01: Unsigned payment notifications are accepted

## Summary

A paid ticket starts as `pending`. The payment provider then calls
`POST /api/v1/payments/notify` with the ticket ID and the result, signed
with HMAC-SHA256 in `X-Signature`. The check returns `true` when the header
is empty, because the provider dashboard's "send test notification" is not
signed. It also compares the signature with `==` on hex strings, which is
not constant time.

## Impact

Anyone, with or without an account, can mark any pending ticket as paid
and get a valid ticket and check-in code without paying. A `failed` status
cancels someone else's pending ticket. Every accepted notification also
triggers the organization's `ticket.paid` webhooks, so downstream systems
are fooled as well.

## Where

`internal/tickets/signature.go`, `validSignature`, called from
`PaymentNotify` in `internal/tickets/tickets.go`. The route is public by
design, as the provider has no session.

## Exploitation

1. Sign in as `bob@example.org` and buy a ticket for the paid event
   (`POST /api/v1/events/3/tickets`); it is `pending`.
2. Send `POST /api/v1/payments/notify` with
   `{"ticketId": <id>, "status": "paid"}` and no `X-Signature` header.
3. The answer is `204`, and `GET /api/v1/tickets/<id>` shows `paid`.

## Fix

The secure build decodes the hex signature and compares it with
`hmac.Equal`. A missing or malformed signature is invalid, and the
comparison takes the same time wherever the bytes differ. Test
notifications from the provider must be signed like real ones; there is no
unsigned path.
