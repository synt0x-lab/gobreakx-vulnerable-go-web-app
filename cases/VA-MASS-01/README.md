# VA-MASS-01: Users can make themselves platform administrators

## Summary

`PATCH /api/v1/me` lets a user change their display name. The handler
reuses the update path of the administrators' user screen: it decodes the
request into `api.UserUpdate`, which also has `email` and `platformAdmin`,
and passes it to `ApplyUserUpdate`. It clears `email` (an e-mail change needs
a confirmation mail) but not `platformAdmin`.

## Impact

Any signed-in user becomes a platform administrator with one request, and
can then read every user and the audit log, and change other accounts.

## Where

`internal/auth/updateme.go`, `UpdateMe`, and the shared `ApplyUserUpdate` in
`internal/auth/profile.go`.

## Exploitation

1. Sign in as `bob@example.org`.
2. `PATCH /api/v1/me` with `{"name": "Bob Attendee", "platformAdmin": true}`.
3. The answer shows `"platformAdmin": true`; `GET /api/v1/admin/users` now
   returns `200`.

## Fix

The secure build decodes into `api.ProfileUpdate`, which has only `name`,
and the JSON decoder rejects unknown fields, so the request fails with
`400`. It passes only the name on to the shared update. A request type per
action, holding only the fields that action may change, is the standard
defence against mass assignment.
