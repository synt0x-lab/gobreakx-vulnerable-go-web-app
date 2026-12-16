# VA-RACE-02: Limited coupons counted in memory without synchronization

## Summary

A coupon can have a use limit (`SPEAKER-GUEST`: free tickets for three
speakers' guests). `memoryRedemptions` counts the uses in memory to save a
database write. The map of counters is guarded by a mutex, but the counter
is not: `take` reads it when the order starts, and the increment happens in
the `done` callback after the ticket has been stored. Between the two,
every other order reads the same old value.

## Impact

Parallel orders all pass the limit check, so a coupon for three gives
free tickets to everyone who sends their order at the same moment. The
count is also per process and lost on every restart, so the limit does
not hold even without a race when more than one instance runs. Concurrent
increments of the plain integer are a data race in the Go memory model
(`go test -race` reports it), so updates can get lost too.

## Where

`internal/tickets/redemptions.go`, `take` (the check, and the increment in
the returned callback), called from `redeem` in `internal/tickets/coupons.go`
and `BuyTicket` in `internal/tickets/tickets.go`.

## Exploitation

1. Sign in (`bob@example.org`).
2. Send twenty `POST /api/v1/events/3/tickets` requests with
   `{"holderName": "Guest", "coupon": "SPEAKER-GUEST"}` at the same moment.
3. Far more than three of them return a ticket with `priceCents` 0.

## Fix

The secure build counts uses in the database with one conditional
statement, `UPDATE coupons SET used = used + 1 WHERE id = ? AND used <
max_uses`, and gives the use back if the order fails. Check and increment
are one atomic step that every instance shares. Shared state must be
changed with an atomic operation or under one lock that covers both the
check and the change.
