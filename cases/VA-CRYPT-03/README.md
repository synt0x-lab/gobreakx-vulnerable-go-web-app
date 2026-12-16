# VA-CRYPT-03: Webhook deliveries do not verify TLS certificates

## Summary

Webhook notifications are sent over HTTPS, but the client's TLS
configuration sets `InsecureSkipVerify` unless the environment variable
`GBX_WEBHOOK_VERIFY_TLS` is `true`. The comment explains the intent (partners
test with self-signed certificates, and verification is switched on when
they go live), but the default is the unverified state, and nothing in
the deployment sets the variable.

## Impact

Anyone on the network path between the application and a partner (a
shared Wi-Fi, a compromised router, a DNS spoof) can present any
certificate and receive the notifications: ticket holders' names, events,
payment states, and the signed bodies. HTTPS gives no protection at all.

## Where

`internal/webhooks/tls.go`, `tlsConfig`, used by the delivery client in
`internal/webhooks/client.go`.

## Exploitation

1. Register an `https://` webhook whose traffic you can intercept, or one
   that points at a server with a self-signed certificate.
2. Trigger a notification (a paid ticket).
3. The delivery completes against the untrusted certificate.

## Fix

The secure build always verifies the certificate against the system
roots and has no switch to turn it off. A partner endpoint for testing
needs a certificate from a real authority (free ones exist); certificate
verification is not something to make optional by configuration, least of
all with the unsafe value as default.
