# GoBreakX

Breakpoint Events — a small event and ticketing platform for meetups and
conferences, written in Go.

## Run

The complete environment (application, MySQL, an OpenID Connect provider, a
mail catcher and a partner sandbox) runs on an internal network without
internet access; only loopback ports are published:

```sh
docker compose -f deploy/compose.yaml up --build --wait
```

- http://localhost:8080 — the application
- http://localhost:8025 — mail catcher
- http://localhost:8090 — partner sandbox (payment checkout)

For development against a local database only:

```sh
docker compose -f deploy/compose.dev.yaml up -d --wait mysql
go run ./cmd/gobreakx
```

The server listens on 127.0.0.1:8080. Demo accounts (password
`breakpoint-demo`): olivia@, alice@, sam@, bob@, carol@ and ada@example.org.

## Configuration

Flags have environment equivalents; the main ones:

| Variable | Meaning |
|---|---|
| `GBX_LISTEN` | listen address, loopback unless `GBX_ALLOW_REMOTE=1` |
| `GBX_DSN` | MySQL DSN |
| `GBX_DATA` | directory for uploaded slides |
| `GBX_BASE_URL` | public URL: the address that browsers use for the application, also used in e-mail links |
| `GBX_KEY`, `GBX_PAYMENT_SECRET` | signing key and the payment provider's shared secret (at least 32 bytes) |
| `GBX_SMTP`, `GBX_MAIL_FROM` | outgoing mail |
| `GBX_OUTBOUND_ALLOW` | host names that imports and webhooks may reach although they resolve to internal addresses |
| `GBX_PARTNER_FEEDS` | base URL of the partner's event feeds |
| `GBX_OIDC_*` | sign-in through an OpenID Connect provider |
| `GBX_OPS_LISTEN` | loopback address for runtime profiles, for platform administrators; empty disables them |

`deploy/production/` is an example deployment for a single host (image,
Compose file and an `env.example` for the settings).

Do not run it on a network that others can reach, and do not push this tree
to a hosted repository with CI (such as GitHub Actions) enabled: its
workflow files are part of the material, not a working CI setup.

## Licence

Apache License 2.0, see `LICENSE` and `NOTICE`.
