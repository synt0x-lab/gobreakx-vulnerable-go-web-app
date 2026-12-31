# Cases

Every case lives in its own directory, named after its ID
(`VA-<CLASS>-<nn>`). IDs are never renumbered or reused; a removed case keeps
its directory with `status: retired`.

| File | Content |
|---|---|
| `case.yaml` | metadata, ground truth markers and practice hints |
| `exploit_test.go` | the HTTP-level exploit; it must succeed against the vulnerable build and fail against the secure one (a trap fails against both) |
| `README.md` | the description, in the fixed structure below |
| `files/` | optional: delivery files (workflows, Dockerfile, IaC) placed into the exported trees only |

`task export` rejects a case whose `case.yaml` or `README.md` does not follow
these rules.

## `case.yaml`

```yaml
id: VA-SQLI-01
title: SQL injection in the event search
summary: One sentence, used in lists and as the page description.
status: v1                      # v1 | pool | retired (+ retiredIn)
trap: false
owasp: ["A05:2025"]
cwe: { primary: 89, accepted: [89, 943] }   # accepted: CWEs that count as a match
asvs: ["v5.0.0-1.2.4"]
difficulty: easy                # easy | medium | hard
detectable_by: [sast, dast]     # sast | dast | sca | secret | iac | ci | manual; empty for a trap
# lures: [sast]                 # traps only: the tool classes the trap is built to mislead
locations:                      # marker comments in the code, e.g. // gbx:VA-SQLI-01 sink
  source: { marker: "VA-SQLI-01 source" }
  hops: [ { marker: "VA-SQLI-01 hop1" } ]
  sink: { marker: "VA-SQLI-01 sink" }
http: { method: GET, path: "/api/v1/events", param: { in: query, name: q } }
links: { checks: [], concepts: [sql-injection], articles: [] }  # IDs of synt0x.com entities
hints:                          # practice mode: from vague to the full solution
  vague: "…"
  concrete: "…"
  solution: "…"
```

A file that differs between the two trees belongs to a case: it holds one of
the case's locations, or the case lists it in `fix_files` (for example
`go.sum`). Files in which the secure build does more than fix the cases are
listed under `beyondCases` in `export.yaml` instead; no fix diff shows them.

## `README.md`

The first line is `# <id>: <title>`, exactly as in `case.yaml`. Then these
sections, in this order, none of them empty; a case may end with an optional
`## Notes` section.

| Real case | Trap |
|---|---|
| `## Summary` — what is wrong, in a few sentences | `## Summary` — what looks wrong |
| `## Impact` — what an attacker gains | `## Why it is safe` — the mechanism that prevents it |
| `## Where` — file, function, and the data flow | `## Where` |
| `## Exploitation` — numbered steps that reproduce it | `## Verification` — what the exploit test tries |
| `## Fix` — what the secure build does and why it is the standard pattern | |

Plain GitHub Markdown: no raw HTML and no `[[…]]` links (the site renders
the description from this file). The fix diff, the CWE, OWASP and ASVS
references and the scanner results are added by the tooling, so they are
not repeated by hand.
