# VA-LOGIC-01: Tickets are paid whatever amount was charged

## Summary

When a ticket costs money, the web app links to the payment provider's
checkout with the ticket ID and the amount in the URL
(`/checkout?ticket=8&amount=4900`). The provider charges what the link says
and sends a signed notification with `ticketId`, `amountCents` and `status`.
The signature is checked, but `settle` only looks at `status`: any paid
amount pays the ticket.

## Impact

Buyers set their own price. Editing the link to `amount=1` buys a 49 euro
ticket for one cent, and the notification is genuine and correctly signed,
so nothing looks wrong on either side. The organizer only notices when the
payouts do not match the ticket sales.

## Where

`internal/tickets/settle.go`, `settle`, called by `PaymentNotify` in
`internal/tickets/tickets.go` after the notification is decoded.

## Exploitation

1. Sign in as `bob@example.org` and buy a ticket for Breakpoint Conf 2027
   (event 3); it is pending.
2. Open the *Pay now* link and change `amount=4900` to `amount=1`.
3. Pay in the sandbox: the ticket is now paid and has an entry code.

## Fix

The secure build compares the charged amount with the price stored with
the ticket and leaves the ticket pending (answering `409`) when they
differ. Values that travel through the user's browser, even to a trusted
third party and back, must be checked against the server's own record.
In a production setup, the amount also belongs in a checkout session that
the shop creates server to server.
