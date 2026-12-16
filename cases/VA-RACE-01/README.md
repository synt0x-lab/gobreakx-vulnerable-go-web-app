# VA-RACE-01: The last seat can be sold more than once

## Summary

`reserve` counts the event's tickets, compares the count with the capacity,
computes the price, inserts the ticket and then writes `sold = count + 1`.
These are separate statements without a transaction or lock: a classic
check-then-act race. Between the check and the insert, other requests pass
the same check.

## Impact

An event sells more tickets than it has seats. For a sold-out conference
this means attendees who paid but cannot get in, refunds and angry
customers; with limited offers such as discounted tickets, the same race
gives away more than intended. The `sold` counter is also wrong afterwards,
because every racing request writes its own `count + 1`.

## Where

`internal/tickets/reserve.go`, `reserve`, called from `BuyTicket` in
`internal/tickets/tickets.go`.

## Exploitation

1. Find or create a published event with one free seat.
2. Send about twenty `POST /api/v1/events/{eventId}/tickets` requests at
   the same time, for example from several signed-in users.
3. More than one request answers `201`; the attendee list has more entries
   than the capacity. If not, try again: the window is a few milliseconds.

## Fix

The secure build takes the seat with one conditional statement,
`UPDATE events SET sold = sold + 1 WHERE id = ? AND sold < capacity`, and
checks that it changed exactly one row. The database serializes the
updates on the row, so only as many updates succeed as there are seats.
The ticket is inserted in the same transaction, so a failure afterwards
gives the seat back. Making the check and the change one atomic operation
is the standard pattern for limited resources.
