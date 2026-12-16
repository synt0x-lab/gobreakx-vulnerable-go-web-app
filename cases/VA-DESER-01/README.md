# VA-DESER-01: An organization backup can carry account records

## Summary

Organization owners download their events and coupons as a backup file and
restore it later, here or in another installation. Platform administrators
have a second backup with all accounts. Both are a gob-encoded `Archive`
whose `Items` field is a slice of the `Item` interface; each record type
has a `restore` method, and the restore loop calls it for every decoded
record.

gob encodes the concrete type's name with every interface value, and the
decoder creates whichever registered type the stream names. The
registration is process-wide, so the organization restore decodes
`UserRecord` values as well as events and coupons, and `UserRecord.restore`
updates or creates an account, including its `PlatformAdmin` flag.

## Impact

Any organization owner, and anyone can create an organization in a real
deployment, becomes a platform administrator: every user, every
organization's data and the audit log. The same route creates new accounts
with a password hash of the attacker's choice.

## Where

`internal/backup/backup.go`, `restore`, with the check in `accepts` in
`internal/backup/accepts.go`.

## Exploitation

1. Sign in as `carol@example.org`, owner of the Gopher Guild.
2. Download `GET /api/v1/orgs/gopher-guild/backup` and decode it into a
   `backup.Archive` with `encoding/gob`.
3. Append `backup.UserRecord{Email: "carol@example.org", Name: "Carol
   Guild", PlatformAdmin: true}`, encode it, and send it to
   `PUT /api/v1/orgs/gopher-guild/backup`.
4. `GET /api/v1/admin/users` now answers `200`.

## Fix

The secure build checks the type of every decoded record before restoring
anything: the organization restore accepts only `EventRecord` and
`CouponRecord`, the account restore only `UserRecord`. An interface in a
deserialized structure lets the data choose the code that runs, so every
endpoint must restrict the types itself; with gob that means an allowlist
per endpoint, or a concrete struct without interface fields.
