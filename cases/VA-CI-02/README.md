# VA-CI-02: The pull request check runs fork code with a write token

## Summary

`.github/workflows/pr-check.yml` tests every pull request and comments
the result. To be allowed to comment on pull requests from forks, it uses
the `pull_request_target` trigger. That trigger runs the workflow from the
base branch with the base repository's privileges; the workflow then checks
out `github.event.pull_request.head.sha`, the contributor's code, and runs
`go test` on it. The actions are referenced by tags (`@v7`), which their
owners can move.

## Impact

Anyone with a GitHub account opens a pull request whose tests run their
code inside the privileged workflow: they read the `GITHUB_TOKEN` (with
`pull-requests: write`) from the runner, poison the Actions cache that
release workflows restore, and reach any secret the repository exposes to
the workflow. A moved or compromised action tag runs foreign code in every
workflow that uses it.

## Where

`.github/workflows/pr-check.yml`, the trigger and the checkout step.

## Exploitation

1. Fork the repository and add a test that, for example, prints the
   token from the runner's environment and Git configuration or writes to
   the Go build cache.
2. Open a pull request: the check runs the test with the base repository's
   token.

## Fix

The secure workflow uses the `pull_request` trigger with a read-only token
and no secrets, does not persist credentials, writes the summary to the
run's page instead of commenting, and pins every action to a full commit
SHA. Code from a pull request must only run in an unprivileged context;
commenting, if needed, belongs in a separate `workflow_run` job that never
runs that code.
