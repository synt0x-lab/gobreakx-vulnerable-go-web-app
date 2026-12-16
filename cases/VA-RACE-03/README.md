# VA-RACE-03: Check-in reads the status before it changes it (trap)

## Summary

`CheckIn` loads the ticket, refuses it if its status is not `paid`, and then
changes the status to `checked_in`. Read on its own, this is the classic
check-then-act pattern: two scans of the same code at the same moment
could both see `paid`.

## Why it is safe

The change is `UPDATE tickets SET status = 'checked_in' WHERE id = ? AND
status = 'paid'`, and the handler looks at the number of rows it changed.
The database evaluates the condition and makes the change in one atomic
step, so of all simultaneous scans only one changes the row; the others
change nothing and get `409`. The earlier status check only produces a
clear message for the common case of a ticket that was already used.

## Where

`internal/tickets/tickets.go`, `CheckIn`, with the query `CheckInTicket`.

## Verification

Get the entry code of Bob's ticket and send it to
`POST /api/v1/orgs/breakpoint/checkin` twenty times in parallel as an
organizer: exactly one request is admitted.
