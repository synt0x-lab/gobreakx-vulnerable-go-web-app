# VA-SSTI-01: Confirmation templates can call into the data layer

## Summary

Organizers can write the confirmation e-mail of their event as a Go
`text/template`, with a preview endpoint. Writing templates is the feature;
the problem is what the template runs with. `mailData` passes the ticket's
fields together with `Store`, the generated query object, and `Ctx`, so that
organizers can "add more about their event", for example the slides. A Go
template may call any exported method of the values it gets, and the query
object has a method for every query of the application.

## Impact

Any organizer of any organization reads the whole database through the
preview: every user's e-mail address, their password hash
(`GetUserByEmail` returns the full row), other organizations' attendees,
webhook secrets, session data. Queries that write (`SetMemberRole`,
`UpdateUser`) are callable too, so an organizer can make themselves a
platform administrator. A saved template does the same on every ticket
sold.

## Where

The template arrives in `PreviewConfirmationMail` and `SetConfirmationMail`
(`internal/events/confirmation.go`), gets its data in `mailData`
(`internal/events/maildata.go`) and runs in `renderMail`.

## Exploitation

1. Sign in as an organizer (`alice@example.org`).
2. `POST /api/v1/orgs/breakpoint/events/1/confirmation-mail/preview` with
   `{"template": "{{range .Store.ListUsers .Ctx}}{{.Email}} {{end}}"}`.
3. The preview lists every account of the platform, including the other
   organization's owner `carol@example.org`.
4. `{{(.Store.GetUserByEmail .Ctx "ada@example.org").PasswordHash}}` shows
   the administrator's password hash.

## Fix

In the secure build the template gets a struct of plain strings about the
one ticket and event, with no methods and no references to other objects.
A user-written template is code that runs on the server: give it only the
data it is meant to show, never services, repositories or contexts.
