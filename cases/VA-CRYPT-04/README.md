# VA-CRYPT-04: MD5 as an HTTP cache validator (trap)

## Summary

`ListPublicEvents` serializes the published events of all organizations,
computes the MD5 sum of that body and sends it as the `ETag`. A request
with a matching `If-None-Match` gets `304 Not Modified`. Scanners commonly
report every use of `crypto/md5` as a weak hash.

## Why it is safe

MD5 is broken where collision or preimage resistance matters: signatures,
certificates, password storage and integrity checks against an attacker.
Here it does none of that. The hashed body is public, and the ETag only
lets a client skip downloading a list it already has. If an attacker
produced two bodies with the same MD5, the only effect would be a client
keeping an older copy of a public list until the next change, and the
attacker does not control the body anyway. The hash covers only published
data, so it reveals nothing about drafts either.

## Where

`internal/events/public.go`, `ListPublicEvents`.

## Verification

The test reads the list and its ETag, has an organizer create an
unpublished event, and checks whether the ETag changes, which would leak
the existence of drafts through the hash. It does not change in either
build. The ETag also matches the MD5 of the exact public body, so nothing
else goes into it.
