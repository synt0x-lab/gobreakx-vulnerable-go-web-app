# VA-SSRF-02: Webhook deliveries follow redirects into the internal network

## Summary

When an organizer registers a webhook, the server resolves the host name
and refuses it if any address is internal. Deliveries happen later, from
the job queue, with an ordinary `http.Client`. That client resolves the
name again and follows redirects, and nothing checks the addresses it
actually connects to. The check and the use are separated in time and in
code.

## Impact

An organizer (or anyone who took over an organizer account) can make the
server send `POST` requests with a JSON body to services that are only
reachable from inside: admin interfaces, cloud metadata endpoints, other
containers of the deployment. The answer is not shown, but state-changing
internal endpoints are enough to do damage, and timing reveals which
addresses are open.

## Where

`internal/webhooks/webhooks.go`: `CreateWebhook` checks the host with
`checkHost`; `post` sends the delivery with the client of
`internal/webhooks/client.go`, `newClient`.

## Exploitation

1. Run a server on a public address that answers every request with
   `307 Temporary Redirect` and `Location: http://<internal host>/<path>`.
2. As an organizer, register it: `POST /api/v1/orgs/breakpoint/webhooks`
   with `{"url": "http://<your server>/hook"}`. The check passes.
3. Wait for a paid ticket, or buy one and pay. The delivery job posts to
   your server, follows the redirect and posts the notification again, to
   the internal host.

A DNS name with a short TTL that first answers with a public address and
later with an internal one (DNS rebinding) passes the check the same way.

## Fix

The secure build delivers with the guarded client of `internal/netguard`,
which checks the resolved address of every connection it opens, after
DNS resolution, including redirect targets. The registration check stays
as an early, friendly error, but it is no longer what protects the
network.
