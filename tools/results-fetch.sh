#!/usr/bin/env bash
# Downloads the files of a published release for a measurement and checks
# that they are the ones the release workflow signed (RELEASING.md,
# "The baseline measurement"):
#
#   tools/results-fetch.sh v1.0.0 dist/release
#
# 1. SHA256SUMS and its Sigstore bundle; the bundle must verify for the
#    release workflow of that tag (keyless, GitHub Actions OIDC).
# 2. Every file SHA256SUMS lists, checked against it. Other files of the
#    release (up to v0.1.7 its results files) are not downloaded.
# 3. The images of images_<version>.txt: each signature must verify for the
#    same identity, then the image is pulled by digest.
#
# GBX_REPO (owner/name) and GITHUB_SERVER_URL select the repository; gh must
# be able to read its releases.
set -euo pipefail

tag=${1:?tag, e.g. v1.0.0}
dir=${2:?download directory}
semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if [[ ! $tag =~ $semver ]]; then
	echo "results-fetch: $tag is not vX.Y.Z[-pre-release]" >&2
	exit 1
fi
version=${tag#v}
repo=${GBX_REPO:-synt0x-lab/gobreakx-vulnerable-go-web-app}
server=${GITHUB_SERVER_URL:-https://github.com}
identity="$server/$repo/.github/workflows/release.yml@refs/tags/$tag"
issuer=https://token.actions.githubusercontent.com
# cosign v3.1.6, as in Taskfile.yml.
cosign=(go run github.com/sigstore/cosign/v3/cmd/cosign@v3.1.6)

mkdir -p "$dir"
cd "$dir"
rm -f SHA256SUMS SHA256SUMS.sigstore.json
gh release download "$tag" --repo "$repo" --pattern SHA256SUMS --pattern SHA256SUMS.sigstore.json
"${cosign[@]}" verify-blob --bundle SHA256SUMS.sigstore.json \
	--certificate-identity="$identity" --certificate-oidc-issuer="$issuer" SHA256SUMS
echo "results-fetch: SHA256SUMS is signed by $identity" >&2

# SHA256SUMS lines are "<hash>  <name>"; the names have no spaces.
mapfile -t files < <(awk '{print $2}' SHA256SUMS)
for f in "${files[@]}"; do
	[[ $f =~ ^[A-Za-z0-9._-]+$ ]] || { echo "results-fetch: unexpected file name '$f'" >&2; exit 1; }
	rm -f "$f"
	gh release download "$tag" --repo "$repo" --pattern "$f"
done
sha256sum --check --strict --quiet SHA256SUMS
echo "results-fetch: ${#files[@]} files match SHA256SUMS" >&2

images="images_$version.txt"
[[ -f $images ]] || { echo "results-fetch: the release has no $images" >&2; exit 1; }
while read -r name ref; do
	[[ $ref == *@sha256:* ]] || { echo "results-fetch: $name is not pinned by digest: $ref" >&2; exit 1; }
	"${cosign[@]}" verify --certificate-identity="$identity" --certificate-oidc-issuer="$issuer" "$ref" >/dev/null
	docker pull -q "$ref" >/dev/null
	echo "results-fetch: $ref signed by the release workflow, pulled" >&2
done <"$images"
