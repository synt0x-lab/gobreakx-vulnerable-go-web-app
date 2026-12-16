# VA-AUDIT-01: Role changes are not recorded in the audit log

## Summary

The application keeps an audit log of security-relevant actions: API
token issuance, password resets, user updates by administrators. Adding a
member to an organization or changing a member's role is not in it. The
handler stores the new role and returns.

## Impact

A role change is a privilege change. If an owner account is taken over,
or an owner abuses their access, the attacker can give organizer rights to
an account they control (with access to attendee data and webhooks) and
nobody can later find out when this happened or who did it. Incident
response has no record to work from.

## Where

`internal/orgs/role.go`, `setRole`, called by `AddMember` in
`internal/orgs/orgs.go`.

## Exploitation

This is a detection gap, not something an attacker triggers directly:

1. Sign in as the owner `olivia@example.org`.
2. `POST /api/v1/orgs/breakpoint/members` with
   `{"email": "bob@example.org", "role": "organizer"}`.
3. Sign in as the platform administrator `ada@example.org` and read
   `GET /api/v1/admin/audit`: there is no entry for the change.

## Fix

The secure build writes a `member.role` entry with the acting user, the
organization, the member and the new role after every role change. Every
change of privileges belongs in the security event log, together with who
made it and when.
