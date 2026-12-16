# Releasing gobreakx

Only the maintainer tags a release. The release workflow
(`.github/workflows/release.yml`) runs for a pushed tag and does the rest.

## Versions

- Tags are [Semantic Versioning 2.0.0](https://semver.org/) with a `v`
  prefix: `v1.0.0`, `v1.0.0-rc.1`. `tools/release-notes.sh` refuses
  anything else.
- A tag with a `-` suffix is a pre-release; its notes are the
  `## [Unreleased]` section of [CHANGELOG.md](CHANGELOG.md). A release
  uses `## [X.Y.Z] - YYYY-MM-DD`. A missing or empty section stops the
  release before anything is built.
- File names and image tags use the version without the `v`
  (`gobreakx-1.0.0-groundtruth.tar.gz`, `ghcr.io/synt0x-lab/gobreakx:1.0.0`).
  There is no `latest` tag.
- A tag is never moved or reused. A flawed release is followed by the next
  number: images may already be in the registry and signatures in the
  public Rekor log.
- Case IDs are never reused. A retired case keeps its ID, `status: retired`
  and `retiredIn`, so results of older versions stay comparable.

## One-time setup on GitHub

1. Public repository; keyless signing records repository, workflow and tag
   in the public Rekor log.
2. Actions → General: workflow permissions *read* (each job asks for more);
   Actions may not create or approve pull requests.
3. Environments → `release`, deployable from tags `v*` only, with the
   maintainer as required reviewer: images and the release wait for an
   approval after CI.
4. Rulesets: tags `v*` only the maintainer may create; `main` requires the
   CI checks.
5. After the first release, link the packages `gobreakx` and
   `gobreakx-secure` to the repository and make them public.
6. Enable private vulnerability reporting ([SECURITY.md](SECURITY.md)).

The exported trees contain deliberately vulnerable GitHub Actions
workflows. They are never pushed to a repository with Actions enabled; the
author repository keeps them under `cases/` only.

## Before tagging

1. `main` is green, and `task lint test test:cases export
   export:determinism` pass locally.
2. `CHANGELOG.md`: for a pre-release, `## [Unreleased]` describes it; for a
   release, rename it to `## [X.Y.Z] - YYYY-MM-DD` and commit. Check the
   notes: `task release:notes VERSION=v1.0.0`.
3. The coverage check of the exporter passes, and every case has its
   README, fix diff and exploit test.

## Tagging

```sh
git switch main && git pull --ff-only
git tag -s v1.0.0 -m "gobreakx v1.0.0"
git push origin v1.0.0
```

| Job | What it does |
|---|---|
| `notes` | the tag is on `main`, a valid version, with a releasable changelog section |
| `ci` | the whole CI for the tagged commit |
| `assets` | the source trees (with and without Git history), the ground truth and the site package; the ground truth must name the tagged commit |
| `images` | builds the vulnerable image (practice mode compiled in, off unless `GBX_PRACTICE=1`) and the secure image, pushes them, writes their CycloneDX SBOMs, signs them by digest with cosign (keyless), attests the SBOMs and the build provenance, verifies the signatures (environment `release`) |
| `publish` | `SHA256SUMS` of every file, signed with `cosign sign-blob`, the files' build provenance, `gh release create --verify-tag` with the notes (environment `release`) |

## The baseline measurement

A measurement always runs on a published version, with the pinned tools:

```sh
task export VERSION=1.0.0      # or download and verify the release files into dist/release
task bench VERSION=1.0.0
task bench:dast VERSION=1.0.0
task score VERSION=1.0.0       # bench/out/gobreakx-results-1.0.0-<date>.{json,md}
```

Every unclassified finding must be reviewed (the results count the ones
not covered by `bench/known-noise.yaml`) before the results are published.
Sign the results file and attach both to the release:

```sh
task results:sign FILE=bench/out/gobreakx-results-1.0.0-<date>.json
```

## Verifying a release

```sh
sha256sum --check SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity="https://github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/.github/workflows/release.yml@refs/tags/v1.0.0" \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com SHA256SUMS
cosign verify ghcr.io/synt0x-lab/gobreakx@sha256:<digest from images_1.0.0.txt> \
  --certificate-identity="https://github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/.github/workflows/release.yml@refs/tags/v1.0.0" \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com
```

## Rehearsing locally

Everything except keyless signing and GitHub's attestations can be
rehearsed with Docker, a throw-away registry and a throw-away key. Nothing
leaves the machine.

```sh
docker run -d --rm --name rehearsal-registry -p 127.0.0.1:5055:5000 registry:3
mkdir -p bin/rehearsal && (cd bin/rehearsal && COSIGN_PASSWORD=rehearsal \
  go run github.com/sigstore/cosign/v3/cmd/cosign@v3.1.6 generate-key-pair)
export COSIGN_PASSWORD=rehearsal
OFFLINE="--key $PWD/bin/rehearsal/cosign.key --use-signing-config=false --tlog-upload=false"
REV=$(git rev-parse HEAD)

task release:assets VERSION=v1.0.0-rc.1 REVISION=$REV
task release:images VERSION=v1.0.0-rc.1 REVISION=$REV REGISTRY=localhost:5055/rehearsal
task release:sboms VERSION=v1.0.0-rc.1
task release:sign COSIGN_FLAGS="$OFFLINE"
task release:verify COSIGN_VERIFY_FLAGS="--key bin/rehearsal/cosign.pub --insecure-ignore-tlog"
task release:checksums COSIGN_FLAGS="$OFFLINE"

docker rm -f rehearsal-registry
```

Then check `sha256sum --check SHA256SUMS` and `cosign verify-blob --key
bin/rehearsal/cosign.pub --insecure-ignore-tlog --bundle
SHA256SUMS.sigstore.json SHA256SUMS` in `bin/release/assets`, and that a
changed `SHA256SUMS` fails the check.
