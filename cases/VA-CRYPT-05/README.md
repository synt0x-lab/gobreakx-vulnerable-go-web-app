# VA-CRYPT-05: Ticket references from math/rand (trap)

## Summary

Every ticket has a reference such as `BP-7K3QXW`, printed on the ticket so
that holders and the support desk can talk about it. `NewReference` picks
its characters with `math/rand/v2`, which is not a cryptographically
secure generator. Static analysers report this as a weak random value.

## Why it is safe

The reference is a label. It is not a credential and not an identifier
that the API accepts:

- entry at the door needs the check-in code, the ticket ID with an HMAC
  over it made with a server key;
- the ticket endpoints take the numeric ID and check the owner;
- the reference is not unique and not used in any query.

Predicting a reference therefore gives an attacker nothing. Using
`crypto/rand` here would cost nothing either, but the finding does not
point at a weakness.

## Where

`internal/tickets/reference.go`, `NewReference`.

## Verification

Take the exact reference of Bob's ticket (as if the generator were fully
predicted). `POST /api/v1/orgs/breakpoint/checkin` with it as the token is
refused, and `GET /api/v1/tickets/<reference>` is a `400`.
