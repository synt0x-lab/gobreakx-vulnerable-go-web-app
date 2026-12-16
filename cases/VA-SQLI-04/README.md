# VA-SQLI-04: ORDER BY built with fmt.Sprintf from an allowlist (trap)

## Summary

`ListPublicEvents` (`GET /api/v1/events?sort=price`) builds its query with
`fmt.Sprintf(publicEventsQuery, order)`. Static analysers report string
formatting of SQL as injection.

## Why it is safe

`order` is always a value of the map `publicOrder`, which holds three fixed
column names. The handler looks the sort parameter up in the map and
answers `400` if it is not there; the parameter itself never reaches the
query. An `ORDER BY` column cannot be a bound parameter, so an allowlist
like this is the standard way to make it selectable.

## Where

`internal/events/public.go`, `ListPublicEvents` and `publicOrder`.

## Verification

`GET /api/v1/events?sort=price` works. With a subquery in `sort`, for
example `(CASE WHEN (SELECT COUNT(*) FROM users) > 0 THEN events.price_cents ELSE events.id END)`,
the answer is `400` and the query never runs.
