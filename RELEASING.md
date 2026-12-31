# Releasing GoBreakX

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
- From v0.1.8 on, a published release is immutable: its files and its tag
  cannot change. Every file must be in the release when it is published;
  what is made later, such as a measurement, gets a release of its own.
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
7. Environments → `results`, deployable from the branch `main` only, with
   the maintainer as required reviewer: the results workflow signs and
   publishes a measurement only after this approval.
8. General → Releases: *Enable release immutability*. It applies to releases
   published afterwards, and is why `results.yml` creates a release of its
   own for each measurement.

The exported trees contain deliberately vulnerable GitHub Actions
workflows. They are never pushed to a repository with Actions enabled; the
author repository keeps them under `cases/` only.

## Before tagging

1. `main` is green, and `task lint test test:cases export
   export:determinism` pass locally.
2. `CHANGELOG.md`: for a pre-release, `## [Unreleased]` describes it and
   stays as it is. For a release, `task release:prepare VERSION=v1.0.0`
   renames it to `## [1.0.0] - <today>` and puts an empty
   `## [Unreleased]` above it; review and commit the change. Check the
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

A published measurement always measures a published release, in the
results workflow (`.github/workflows/results.yml`). Start it from
`main` with the version:

```sh
gh workflow run results.yml --ref main -f version=v1.0.0
gh run watch
```

| Job | What it does |
|---|---|
| `measure` | stops if a measurement of this version is already published for the day; `task results:fetch`: the release's `SHA256SUMS` must be signed by `release.yml@refs/tags/v1.0.0`, every file must match it, both images must carry that signature and are pulled by digest; then `task bench`, `task bench:dast` on the released images and `task score`. The results are in the job summary and the `results` artifact, the raw reports and the logs of the Nuclei scans in `reports`, which is kept after a failed measurement too |
| `publish` | after the approval in the environment `results`: `cosign sign-blob` (keyless) of `gobreakx-results-1.0.0-<date>.json`, check of the signature, the signed files as the artifact `results-signed`; then `tools/results-release.sh` creates the release `results-v1.0.0-<date>` with the file, its `.sigstore.json` bundle and the `.md` summary; an existing tag or release is never replaced |

The tag of a measurement's release points to the commit of `main` that the
workflow ran on, and the release is not marked as the latest one. The
measurements of v0.1.1 to v0.1.7 are in the measured releases themselves.

Do not change `.github/workflows` on `main` between the start of the run and
the end of `publish`: after such a change GitHub does not let the workflow's
token create the release. The signed files can still be published by hand,
with a `gh` login that may change workflows:

```sh
gh run download <run> -n results-signed -D bin/results
tools/results-release.sh create v1.0.0 bin/results/gobreakx-results-1.0.0-<date>.json <commit of the run>
```

`task score` also downloads the pinned RuleMapX release and checks its
signature (`tools/rulemapx-fetch.sh`). When a tool pin changes,
check that RuleMapX has a file for the new version (otherwise the claims are
unknown and gosec's missing CWEs are not supplied; `gbx-score` warns), and
for Nuclei update the expected template numbers in `tools/bench-dast.sh`.

Approve `publish` only after reviewing the results: every unclassified
finding (the results count the ones not covered by
`bench/known-noise.yaml`) and every conspicuous result of a tool
(`bench/tool-review.yaml`: a broken run is fixed first, a real result
gets its reason). Compare each tool's run time and findings with the last
measurement too: a scan that ended early looks like a tool that finds
little. Reject it otherwise; nothing is signed or published.

The same steps run locally for development; their results are never
published:

```sh
task results:fetch VERSION=v1.0.0   # or task export VERSION=1.0.0 for the working tree
task bench VERSION=1.0.0
task bench:dast VERSION=1.0.0 IMAGES=dist/release/images_1.0.0.txt
task score VERSION=1.0.0            # bench/out/gobreakx-results-1.0.0-<date>.{json,md}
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

## Verifying a results file

A results file is signed by the results workflow on `main`, not by the
release workflow. It is in the release `results-v1.0.0-<date>`; up to v0.1.7
it is in the measured release itself. Check the signature, then that the file
belongs to the release you have verified above:

```sh
gh release download results-v1.0.0-<date> --repo synt0x-lab/gobreakx-vulnerable-go-web-app
f=gobreakx-results-1.0.0-<date>.json
cosign verify-blob --bundle "$f.sigstore.json" \
  --certificate-identity="https://github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/.github/workflows/results.yml@refs/heads/main" \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com "$f"
jq -r '.gobreakx | "\(.version) \(.commit)"' "$f"
tar -xOzf gobreakx-1.0.0-groundtruth.tar.gz groundtruth.json | jq -r '"\(.version) \(.commit)"'
```

The two lines must be equal.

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

The results workflow is rehearsed on a published release: its fetch step
checks the real keyless signatures, and only the signing of the results
uses the throw-away key. `BENCH_OUT` keeps the outputs apart from
`bench/out`.

```sh
task results:fetch VERSION=v1.0.0
task bench VERSION=1.0.0 BENCH_OUT=bin/rehearsal/bench
task bench:dast VERSION=1.0.0 BENCH_OUT=bin/rehearsal/bench IMAGES=dist/release/images_1.0.0.txt
task score VERSION=1.0.0 BENCH_OUT=bin/rehearsal/bench
f=$(ls bin/rehearsal/bench/gobreakx-results-1.0.0-????-??-??.json)
task results:sign FILE="$f" COSIGN_FLAGS="$OFFLINE"
task results:verify FILE="$f" COSIGN_VERIFY_FLAGS="--key bin/rehearsal/cosign.pub --insecure-ignore-tlog"
```
