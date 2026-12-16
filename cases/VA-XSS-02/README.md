# VA-XSS-02: Stored XSS through the speaker bio in the web app

## Summary

Speakers write a bio under *My account*; it is stored as it is
(`PUT /api/v1/me/bio`) and listed with the organization's speakers on every
published event (`GET /api/v1/events/{id}/speakers`). The event page of the
single-page app shows it with the `SpeakerBio` component, which inserts it
with `dangerouslySetInnerHTML` so that speakers can use links and
emphasis. React's escaping is switched off for exactly the field an
outsider controls.

## Impact

A speaker, or anyone who took over a speaker account, runs script in the
browser of every visitor of the event page, inside the application's
origin. In this build the session cookie is readable by scripts, so the
script can send it away; in any case it can call the API as the visitor:
buy or cancel tickets, read an organizer's attendee lists, or, for a
platform administrator, change other users.

## Where

`web/src/SpeakerBio.tsx`, `SpeakerBio`, used by `EventDetail` in
`web/src/Public.tsx`; the bio is stored by `SetMyBio` in
`internal/auth/bio.go`.

## Exploitation

1. Sign in as `sam@example.org` and save the bio
   `<img src=x onerror="alert(document.cookie)">` under *My account*.
2. Open `#/events/3` in the web app, as any visitor: the handler runs.

## Fix

The secure build renders the bio as text (`{bio}`), with line breaks kept
by CSS: markup is shown, never interpreted. If formatting is needed, a
restricted format (Markdown without raw HTML) or a sanitizer such as
DOMPurify with a small allowlist must run on the output, not only on
input.
