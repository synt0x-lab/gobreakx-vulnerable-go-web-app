# Contributing to gobreakx

Thank you for your interest. The most useful contribution is a **new
case**: a weakness, or a trap that looks like one, with an exploit test that
proves it. Bug reports for the tooling and the scoring are welcome too.

## Licence

gobreakx is licensed under the [Apache License 2.0](LICENSE). There is no
contributor licence agreement: by submitting a contribution you license it
under the Apache License 2.0, as its section 5 says. Only submit work you
have the right to submit.

## Proposing a case

Open an issue with the **New case** form first. It asks for what the
weakness is, where it would live in Breakpoint Events, how it is exploited,
how the secure build fixes it and which tools you expect to find it. A
short discussion saves you work: the case should fit the application's
domain, not duplicate an existing case and be fixable with the standard
pattern for its class.

A weakness you found that nobody planted is a case proposal as well; say
so in the form, and you are credited in the case.

## Writing a case

[cases/README.md](cases/README.md) is the reference. In short:

1. **ID.** `VA-<CLASS>-<nn>`, the next free number of the class. An ID is
   never reused or renumbered.
2. **Code.** The vulnerable and the secure variant: files with the
   `secure` build tag (`x_vuln.go` / `x_secure.go`) or, for other files,
   `name.vuln.ext` / `name.secure.ext`. Files of the SDLC cases (workflows,
   Dockerfile, dependencies) go under `cases/<id>/files/`.
3. **Markers.** `// gbx:<id> sink` (and `source`, `hop1`, … where the data
   flow passes) on the line before each location, in both variants. The
   exporter strips them and turns them into the ground truth.
4. **`case.yaml`.** Title, one-sentence summary, OWASP category, primary
   and accepted CWEs, ASVS requirement, difficulty, the tool classes that
   can detect it (`detectable_by`; for a trap, `lures`), HTTP coordinates
   for DAST, and three hints from vague to the full solution.
5. **`README.md`.** Summary, Impact, Where, Exploitation, Fix (a trap:
   Summary, Why it is safe, Where, Verification). Plain Markdown.
6. **`exploit_test.go`.** Succeeds against the vulnerable build and fails
   against the secure one; use the helpers in `cases/harness`.

Nothing in the code may give the case away: no comments, identifiers or
file names that say "vulnerable", "insecure", "unsafe", "exploit", a CWE or
a case ID. `task export` checks this.

Before opening the pull request:

```sh
task lint test test:cases export export:determinism
```

## Code style and commits

Go code follows `golangci-lint` with the repository's configuration
(`task lint`). Keep commits focused, with a message that says why.

## Security issues

Some problems must not be reported publicly; [SECURITY.md](SECURITY.md)
says which and how.
