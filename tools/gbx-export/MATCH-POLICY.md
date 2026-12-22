# gobreakx match policy

This file explains how a scanner finding is matched against the gobreakx
ground truth (`groundtruth.json`). `gbx-score` implements these rules.

## Scope

Every tool run has a class: `sast`, `dast`, `sca`, `secret`, `iac` or
`ci`. A tool is scored on the cases in its class's scope:

- a real case whose `detectableBy` names the class;
- a trap whose `lures` names the class (the tool classes the trap is built
  to mislead).

The other cases are **NA** for that tool and are left out of its main
numbers. A finding on an out-of-scope case is still matched to it and
shown, and the results also give the numbers over all cases
(`metricsAllCases`), so a tool that finds more than its class promises is
visible.

## Source findings

1. **Location.** The finding's file equals the file of the case's source, a
   hop or the sink in the scanned variant, and its start line is at most
   **2 lines** away from that location. Paths are relative to the root of
   the exported tree.
   - A location with a `module` is a requirement in `go.mod`. Dependency
     scanners name the module, not the line: a finding in that `go.mod`
     (or the `go.sum` next to it) whose message or rule names the module
     path, or a package of it, is on the location, whatever its line.
   - A location with a `commit` is a file in that commit of the vulnerable
     tree's Git history (release file `vulnerable-src.git.tar.gz`). A
     history scanner's finding that names a different commit is not on it.
2. **Class.** One of the finding's CWE IDs is in the case's `accepted` list.
   When the tool gives no CWE, the run may supply one, and the finding
   records where it came from (`cweSource`):
   - `rule-map`: the run's rule→CWE table (`ruleCWE` in the results). A
     rule is mapped by what it detects, never by the case it happens to
     hit, and only when the weakness is unambiguous: the CWE in the tool's
     documentation, or else the CWE of GitHub's CodeQL query for the same
     weakness. Where the tool's own source gives a rule a CWE but its report
     leaves it out, the table has that CWE, taken from RuleMapX.
   - `class-default`: the tool's class implies it: CWE-798 for a secret
     scanner, CWE-1395 for a dependency scanner (`defaultCWE`).

   A finding still without any CWE that meets rule 1 is counted as
   **location-only**, separately from the main numbers.
3. **Once per case.** A case is hit at most once per variant; further
   findings on the same case are neither true nor false positives.
4. **Unclassified.** A finding that hits no case is unclassified. It is not
   counted as a false positive, because it may be a real, unintended
   weakness; unclassified findings are reviewed by hand. Each one either
   becomes a new case or is explained in the measurement's
   `known-noise.yaml`; the results mark it with the entry's id
   (`knownNoise`) and count the findings not reviewed yet.

**Levels.** A run may set `minLevel`, when the tool itself marks by SARIF
level what it does not consider a finding. govulncheck reports advisories
in code that is only imported or only required as informational ("your
code doesn't appear to call"), at levels `warning` and `note`; its runs use
`minLevel: error`, a vulnerable symbol that is called.

## Request findings (DAST)

A dynamic scanner reports requests, not source lines. For those findings,
rule 1 is replaced by:

1. **Request.** The finding's path (escaped, without query string)
   matches the case's `http.path` template, where `{name}` stands for one
   path segment and a template ending in `/` also covers every path below
   it. When both the finding and the case name a method or a parameter,
   they must be equal (parameter names case-insensitively).

Rules 2 to 4 apply unchanged. A case without `http` coordinates cannot be
found by a request-based tool; its outcome is **NA** and it is left out of
that tool's numbers. Identical findings (same rule, method, path and
parameter) are counted once.

## Outcomes

| Variant | Real case | Fixed case or trap |
|---|---|---|
| vulnerable | hit = TP, missed = FN | hit = FP, missed = TN |
| secure | — | hit = FP, missed = TN |

In the secure variant every real case is fixed; its location is the fixed
sink. Traps are code that looks suspicious but is safe, in both variants.

Rates per variant and combined: precision TP/(TP+FP), recall TP/(TP+FN),
F1, false-positive rate FP/(FP+TN), Youden's J = recall − FPR. A rate whose
denominator is zero is reported as undefined.

## Claims (not part of the score)

For the tools that [RuleMapX](https://github.com/synt0x-lab/rulemapx) covers, the
results also say whether the tool **claimed** the case's primary CWE:
whether a rule that ran, in the version and configuration measured, names
it in the tool's own source. Claims change no outcome and no metric.

| `claim.result` | Meaning (vulnerable variant, real cases) |
|---|---|
| `claimed-found` | claimed, and hit; `foundBy` says whether by a claiming rule (`primary`) or another one |
| `claimed-not-found` | claimed, missed |
| `found-other-claim` | not claimed, but the rule that hit claims another CWE of the `accepted` list |
| `found-without-claim` | not claimed, and the rule that hit claims none of the accepted CWEs |
| `not-claimed-not-found` | neither |
| `claim-unknown` | no claim data for the version, the configuration or the rule |

- A source rule counts only for cases in one of its languages.
- "Not claimed" speaks of the rules RuleMapX has records of. The results
  name the components it has none of.
- **A claim is not a promise to find the weakness in any application.** Many
  Nuclei templates test one published vulnerability of one product.
  `cveRuleCount` counts the claiming templates that are CVE or CNVD templates
  by ID or directory; the others can be specific to one product too.
- The number of claims says how a tool labels its rules. It is no measure
  of quality, so no rate or ranking is made from it.

The OWASP Benchmark answer keys (`expectedresults-<variant>.csv`) list the
same cases without locations.
