# VA-AUDIT-03: The whole user record is passed to the sign-in log (trap)

## Summary

After a successful sign-in, `SignIn` logs `"account", account(row)`. The row
is the full user record from the database: e-mail address, name, password
hash and SSO subject. Passing a whole record to a logger usually writes
every field, which is how password hashes and personal data end up in log
storage that many more people and systems can read than the database.

## Why it is safe

`account` is a named type over the record with a `LogValue` method, so it
implements `slog.LogValuer`. slog calls `LogValue` before the value reaches
any handler, text or JSON, and writes only what it returns: the account ID,
whether it is a platform administrator and whether it signs in with SSO.
The redaction belongs to the type, so every log call that uses `account`
gets it.

## Where

`internal/auth/session.go`, `SignIn`, and `internal/auth/account.go`.

## Verification

Sign in as `bob@example.org` and read the application log: the
`signed in` record contains `"account":{"id":4,"platformAdmin":false,"sso":false}`
and neither the e-mail address nor the hash.
