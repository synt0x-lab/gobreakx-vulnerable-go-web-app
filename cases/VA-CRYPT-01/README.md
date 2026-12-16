# VA-CRYPT-01: Passwords are stored as unsalted SHA-256

## Summary

`HashPassword` stores a password as `sha256$` followed by the hex SHA-256
digest of the password. SHA-256 is a fast general-purpose hash: there is no
salt and no work factor.

## Impact

The password table leaks more often than one expects: backups, database
dumps, an SQL injection elsewhere. With this table, an attacker hashes
each candidate of a password list once and compares; a single GPU does
billions of SHA-256 computations per second, so most real passwords fall
within minutes, and precomputed tables work because there is no salt.
Users who share a password share a hash, so cracking one cracks all.
Since people reuse passwords, the damage reaches beyond this application.

## Where

`internal/auth/passwordhash.go`, `HashPassword` and `CheckPassword`.

## Exploitation

1. Get a copy of the `users` table (for the demo, read it from the
   database).
2. For every candidate password, compute `sha256(candidate)` in hex and
   compare it with the stored value after `sha256$`.
3. The demo password `breakpoint-demo` is found at once.

## Fix

The secure build stores an Argon2id hash in PHC format with a random
16-byte salt and the OWASP minimum parameters (19 MiB memory, 2
iterations). Every guess then costs real memory and time, and the salt
makes every hash unique. Use a password hashing function (Argon2id,
scrypt, bcrypt), never a plain hash.
