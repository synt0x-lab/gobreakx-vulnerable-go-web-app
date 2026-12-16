# VA-REDOS-01: Nested quantifiers in the slug pattern (trap)

## Summary

Event slugs are checked with `^([a-z0-9]+(-[a-z0-9]+)*)+$`. The pattern has
a quantified group inside a quantified group that can match the same text
in many ways. In a backtracking engine (PCRE, Java, JavaScript, Python's
`re`), an input such as five thousand letters followed by `!` makes the
match try an exponential number of splits: a classic ReDoS. Pattern-based
scanners report it.

## Why it is safe

Go's `regexp` package implements RE2: it compiles the pattern to an
automaton and never backtracks, and it guarantees matching time linear in
the length of the input. The nested quantifiers cost nothing extra. The
request body is also limited to 64 KiB by the JSON decoder. The pattern is
needlessly complicated (`^[a-z0-9]+(-[a-z0-9]+)*$` matches the same slugs),
but it is not a denial-of-service risk here.

## Where

`internal/events/events.go`, `slugRE`, used by `validInput`.

## Verification

Create an event whose slug is 5000 letters followed by `!`: the answer is
`400` within milliseconds.
