# VA-SQLI-03: Second-order SQL injection through the organization name

## Summary

An owner can rename their organization; the rename stores the name with a
parameterized query, so nothing goes wrong there. Later, the ticket sales
report runs as a background job. It puts the organizer's name into each row
as a constant column, and builds that column with `fmt.Sprintf("SELECT '%s'
AS organizer, ...", org.Name)`, on the reasoning that the name "comes from
our own database". The quote in the name ends the string literal, and the
rest of the name is SQL.

## Impact

The owner of any organization (anyone can found one) reads arbitrary data
of the whole platform into their report: every user's e-mail address and
password hash, other organizations' events and attendees, webhook secrets.
Because the query runs later and elsewhere than the input, request-level
scanners and reviews of the rename endpoint do not see it.

## Where

The name is stored by `UpdateOrg` (`internal/orgs/orgs.go`) and pasted into
the query in `salesRows` (`internal/reports/sales.go`), which the job `run`
in `internal/reports/reports.go` calls.

## Exploitation

1. Sign in as an owner (`carol@example.org`, Gopher Guild).
2. `PATCH /api/v1/orgs/gopher-guild` with the name
   `x' AS organizer, email AS title, NOW() AS starts, 0 AS sold FROM users UNION ALL SELECT 'x`.
3. `POST /api/v1/orgs/gopher-guild/reports`, then
   `GET /api/v1/orgs/gopher-guild/reports/latest`: the CSV has one row per
   user of the platform, with the e-mail address in the event column.

## Fix

The secure build binds the name as a query parameter (`SELECT ? AS
organizer, ...`). Every value that reaches SQL is a parameter, wherever it
was read from; data from the database is only as trustworthy as whoever
wrote it.
