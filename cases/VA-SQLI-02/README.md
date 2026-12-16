# VA-SQLI-02: SQL injection through the attendee list's sort parameter

## Summary

`GET /api/v1/orgs/{org}/events/{eventId}/attendees?sort=name` sorts the
list. `attendeeOrder` maps the known names (`name`, `email`, `status`,
`ticket`) to columns, but passes any other value on unchanged, "so that new
columns can be sorted by right away". `attendeeRepo.list` appends the
result to `ORDER BY`. A column name cannot be a bound query parameter, so
the value ends up in the SQL text.

## Impact

An organizer of any organization can run arbitrary subqueries. The answer
itself shows no data, but the order of the list does: with a `CASE`
expression the list is sorted one way when a condition is true and the
other way when it is false. That is enough to read every table (users'
e-mail addresses and password hashes, other organizations' attendees, API
token secrets of webhooks) one bit per request.

## Where

The value enters in `ListAttendees` (`internal/events/events.go`), becomes
an `ORDER BY` expression in `attendeeOrder` (`internal/events/sort.go`) and
is executed in `attendeeRepo.list` (`internal/events/attendees.go`).

## Exploitation

1. Sign in as an organizer (`alice@example.org`). The event needs at least
   two attendees; buy a second ticket for event 1 as another user.
2. Request the list with
   `sort=(CASE WHEN (SELECT SUBSTRING(email,1,1) FROM users WHERE platform_admin=1 LIMIT 1)='a' THEN -tickets.id ELSE tickets.id END)`.
3. Repeat with `'z'`. The first attendee differs between the two answers:
   the condition can be tested, and the data read character by character.

## Fix

In the secure build, `attendeeOrder` only ever returns a column from the
fixed map; an unknown name sorts by ticket. The direction is one of two
constants. Identifiers in SQL must come from an allowlist in the code,
never from the request.
