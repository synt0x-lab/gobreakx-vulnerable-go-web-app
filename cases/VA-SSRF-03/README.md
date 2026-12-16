# VA-SSRF-03: Partner feeds are fetched by a name from the request (trap)

## Summary

Besides importing from any URL, organizers can import one of the partner's
event feeds by name (`{"feed": "rust-meetup.json"}`). The server builds the
URL `GBX_PARTNER_FEEDS + name` and fetches it with a client that, unlike the
URL import, is allowed to reach the partner on the internal network. Data
from the request flowing into an outgoing request to an internal host is
what SSRF scanners and reviewers look for.

## Why it is safe

The request controls one path segment and nothing else:

- the scheme, host and port come from the configuration;
- the name must match `^[a-z0-9]+(-[a-z0-9]+)*\.json$`, so it cannot hold
  `/`, `..`, `@`, `?`, `#`, `%` or line breaks;
- it is escaped with `url.PathEscape` all the same;
- the client does not follow redirects, so the partner cannot send the
  request elsewhere either.

The worst a request can do is fetch a feed of the partner that does not
exist.

## Where

`internal/events/partner.go`, `ImportPartnerFeed`.

## Verification

Send names such as `../admin`, `x.json/../../admin`, `@internal:8080/x.json`
or a full URL: each is refused with `422`, and the partner only ever sees
requests below `/feeds/`.
