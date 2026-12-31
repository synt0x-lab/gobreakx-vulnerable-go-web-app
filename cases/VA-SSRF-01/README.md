# VA-SSRF-01: Server-side request forgery in the event import

## Summary

Organizers can create a draft event from a partner's event feed:
`POST /api/v1/orgs/{org}/events/import` with a `url`. The server fetches the
URL with a plain `http.Client`. When the answer is not a usable event
description, the error includes the HTTP status and the first 512 bytes of
the body, "so that the organizer can see what the URL serves".

## Impact

The request comes from the server, inside the network. An organizer, or
anyone who takes over an organizer account, can reach services that are
not exposed to the internet: internal admin interfaces, other containers,
and cloud metadata endpoints where they exist. The preview turns it into a
full read: the attacker sees the internal responses. In the Compose
environment, for example, the mail catcher's API (`http://mailpit:8025`)
holds every password-reset link the application has sent.

## Where

`internal/events/import.go`, `ImportEvent` (the URL from the request body),
and `fetchFeed` in `internal/events/fetch.go`.

## Exploitation

1. Sign in as `alice@example.org` (organizer).
2. Send `POST /api/v1/orgs/breakpoint/events/import` with
   `{"url": "http://mailpit:8025/api/v1/messages"}` (Compose environment),
   or any other internal address.
3. The answer is `422` with `"preview"`: the beginning of the internal
   service's response.

## Fix

The secure build accepts only `http` and `https` URLs without user
information, and fetches them with `netguard.Client`. That client checks
the resolved IP address of every connection it opens and refuses every
address that is not public: loopback, private, link-local, shared,
multicast and unspecified addresses, and special-purpose networks such as
reserved and documentation ranges and IPv6 transition addresses (NAT64,
6to4, Teredo). Because the check runs at connection time, it also covers
redirects and DNS answers that change between lookups. Hosts the operator
lists in `GBX_OUTBOUND_ALLOW` (the partner sandbox in the Compose
environment) are the only exception.
