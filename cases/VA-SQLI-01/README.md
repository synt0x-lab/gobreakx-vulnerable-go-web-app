# VA-SQLI-01: SQL injection in the event search

## Summary

The event search of an organization (`GET /api/v1/orgs/{org}/events?q=`) builds its SQL statement with
`fmt.Sprintf`, placing the search term inside a `LIKE '%…%'` literal. A
quote in the term ends the literal, and the rest of the term becomes SQL.

## Impact

Any member of an organization, including speakers, can read every table
the application's database account can read: e-mail addresses and password
hashes of all users, the events and drafts of other organizations, tickets
and webhook secrets.

## Where

`internal/events/search.go`, method `search` (called from `ListOrgEvents`):
the term comes from the `q` query parameter, is formatted into the statement, and the statement is
executed with `QueryContext`. The organization ID is passed as a real
parameter (`?`), which makes the query look parameterized at a glance.

## Exploitation

1. Sign in as `sam@example.org` (speaker, password `breakpoint-demo`).
2. Confirm the injection; a single quote yields an error:
   `GET /api/v1/orgs/breakpoint/events?q='` → `500`.
3. The query returns four columns (`id`, `title`, `venue`, `starts_at`).
   Append a `UNION` and comment out the rest of the statement:

   ```
   GET /api/v1/orgs/breakpoint/events?q=x%25'%20UNION%20SELECT%20id,email,password_hash,NOW()%20FROM%20users%20--%20
   ```

4. The response lists every user's e-mail address as `title` and password
   hash as `venue`.

## Fix

The secure build passes the search pattern as a query parameter and escapes
the `LIKE` wildcards, so a term can neither leave the literal nor match
everything with `%`:

```go
pattern := "%" + likeEscaper.Replace(term) + "%"
rows, err := h.db.QueryContext(ctx, "… AND title LIKE ? …", u.OrgID, pattern)
```

Static queries in gobreakx use sqlc; hand-written dynamic queries must still
use placeholders for every value. ASVS 5.0 requirement 1.2.4.
