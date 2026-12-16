# VA-IDOR-01: Any user can read any ticket by its ID

## Summary

`GET /api/v1/tickets/{ticketId}` needs a signed-in user, and the web app
only links to the user's own tickets. But the handler loads the ticket with
`GetTicket(id)`, which has no condition on the owner. The ticket list
endpoint next to it does filter by user, which makes the gap easy to miss
in review.

## Impact

Ticket IDs are consecutive numbers, so any user can walk through all of
them and read every holder's name, the event, the price paid and the
status. With the holder's name and event, the attacker can also target
attendees with convincing phishing ("your ticket for ... has a problem").

## Where

`internal/tickets/get.go`, `GetTicket`. The policy of the route is `user`
(`internal/app/app.go`), which only checks that someone is signed in.

## Exploitation

1. Sign in as `sam@example.org`, who has no tickets.
2. `GET /api/v1/tickets/1` returns `200` with Bob's ticket.
3. Increase the ID to read the other tickets.

## Fix

The secure build loads the ticket with `GetUserTicket(id, userID)`, whose
query includes `AND tickets.user_id = ?`. Another user's ticket then gives
the same `404` as a ticket that does not exist, so the answer does not
even confirm that the ID is in use. Checking ownership in the query that
loads the object is the standard pattern for object-level authorization.
