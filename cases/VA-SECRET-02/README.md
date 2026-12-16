# VA-SECRET-02: Production secrets remain in the Git history

## Summary

The vulnerable tree comes with its Git history
(`vulnerable-src.git.tar.gz`). The first commit added the production
deployment example together with its filled-in `deploy/production/.env`:
the signing key, the payment provider's shared secret and both database
passwords. The next commit removed the file and added `env.example` with
empty values. The current tree is clean; the first commit is not, and it
is part of every clone and fork.

## Impact

Whoever has a copy of the repository reads the production secrets with one
`git show`. With the application key they make a valid entry code for any
ticket and a preview link for any draft event, with the payment secret
they sign payment notifications that mark any ticket as paid, and with
the database passwords they log in to a database that the production
Compose file even publishes. Removing the file afterwards changes none of
this.

## Where

`deploy/production/.env` in the first commit of the history (the ground
truth names the commit).

## Exploitation

1. Unpack the release with history and run `git log --stat`: the first
   commit adds `deploy/production/.env`, the second deletes it.
2. `git show HEAD~1:deploy/production/.env` prints the secrets.

## Fix

The secure tree is released without that commit: its `env.example` has
empty values and the real `.env` never enters version control. A secret
that was committed is compromised: rotate it first, then remove it from
the history (`git filter-repo`) and have every clone replaced. A secret
scan of the full history in CI, and a pre-commit hook, catch it before it
is pushed.
