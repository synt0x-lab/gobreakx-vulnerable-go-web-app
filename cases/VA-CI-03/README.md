# VA-CI-03: The lint workflow pipes an install script from a branch into a shell

## Summary

`.github/workflows/lint.yml` installs golangci-lint with
`curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/HEAD/install.sh | sh`.
The script comes from the tool's default branch, so its content changes
with every commit there, and it runs as soon as it is downloaded: nothing
pins its version or checks a checksum, and the script in turn downloads
the binary it installs.

## Impact

Whoever can change that branch, the account behind it, or the response on
the way (a compromised CDN or proxy), runs code in this project's CI on
every push and pull request: with the job's token, the checked-out source
and anything else the runner can reach. A breaking change upstream also
breaks the build without any change here.

## Where

`.github/workflows/lint.yml`, the *Install golangci-lint* step.

## Exploitation

1. Assume control of the content served at the script's URL (for an
   exercise: change the URL to a script of your own).
2. Push a commit: the lint job runs that script.

## Fix

The secure workflow installs a fixed release with `go install
github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0`, which the
Go checksum database verifies. Tools downloaded in CI must be pinned to a
version and checked against a known checksum before they run.
