# VA-CI-01: Script injection in the issue triage workflow

## Summary

`.github/workflows/triage.yml` labels new issues. Its shell step assigns
`title="${{ github.event.issue.title }}"`. GitHub replaces the expression
with the title text before the shell runs, so the title is not data in a
variable but part of the script itself.

## Impact

Anyone who can open an issue in a public repository can make the step run
commands of their choice on the runner, with the job's `GITHUB_TOKEN`
(`issues: write` here) and any secrets the job has. In workflows with wider
permissions this leads to changed code, releases or stolen secrets: a
supply-chain compromise started from an issue title.

This file is only placed into the exported trees. Never push an exported
tree to a repository with GitHub Actions enabled.

## Where

`.github/workflows/triage.yml`, job `label`, step "Choose a label" (in the
author repository: `cases/VA-CI-01/files/.github/workflows/`).

## Exploitation

1. Read the workflow: the `run:` script contains
   `${{ github.event.issue.title }}` inside double quotes.
2. A title that closes the quote and adds a command would be executed by
   the shell, because expressions are expanded as text before the script
   starts.
3. Workflow linters (actionlint, zizmor) report the expression in `run:`.

## Fix

The secure workflow passes event data through environment variables
(`TITLE: ${{ github.event.issue.title }}` under `env:`) and the script uses
`"$TITLE"`. The shell then treats the title as a value, never as code. This
is GitHub's documented pattern for untrusted input in workflows.
