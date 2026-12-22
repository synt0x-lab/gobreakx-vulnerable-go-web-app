#!/usr/bin/env bash
# Downloads the pinned RuleMapX release (which rule of which tool version
# claims which CWE, https://github.com/synt0x-lab/rulemapx) into a
# directory and checks it (ADR-0021):
#
#   tools/rulemapx-fetch.sh .tools/rulemapx
#
# 1. SHA256SUMS has the hash pinned here, and its Sigstore bundle verifies
#    for RuleMapX's release workflow at the pinned tag (keyless).
# 2. Every file of a tool version (<tool>-<version>.json) matches it.
#    rulemapx.json is not downloaded: it has only the newest version of
#    each tool, not the measured one.
#
# A complete, matching directory is not downloaded again: SHA256SUMS with
# the pinned hash is the file whose signature was verified. To update,
# change the version and the hash together, after verifying the signature.
set -euo pipefail

version=0.1.0
sums_sha256=e7cd586daa5145b1c33bf36dff9b1701a4be07669195e1964bb445b69a4caa72
dir=${1:?download directory}
base=https://github.com/synt0x-lab/rulemapx/releases/download/v$version
identity="https://github.com/synt0x-lab/rulemapx/.github/workflows/release.yml@refs/tags/v$version"
issuer=https://token.actions.githubusercontent.com
# cosign v3.1.6, as in Taskfile.yml.
cosign=(go run github.com/sigstore/cosign/v3/cmd/cosign@v3.1.6)

# tool_sums prints the SHA256SUMS lines of the tool version files.
tool_sums() { grep -E '^[0-9a-f]{64} [ *][a-z]+-[0-9][0-9A-Za-z.-]*\.json$' SHA256SUMS; }
complete() {
	echo "$sums_sha256  SHA256SUMS" | sha256sum --check --status 2>/dev/null &&
		tool_sums | sha256sum --check --strict --status 2>/dev/null
}

mkdir -p "$dir"
cd "$dir"
if complete; then
	echo "rulemapx-fetch: RuleMapX $version is up to date" >&2
	exit 0
fi
for f in SHA256SUMS SHA256SUMS.sigstore.json; do
	curl -fsSL --retry 3 -o "$f" "$base/$f"
done
echo "$sums_sha256  SHA256SUMS" | sha256sum --check --strict --quiet
"${cosign[@]}" verify-blob --bundle SHA256SUMS.sigstore.json \
	--certificate-identity="$identity" --certificate-oidc-issuer="$issuer" SHA256SUMS
mapfile -t files < <(tool_sums | awk '{sub(/^\*/, "", $2); print $2}')
for f in "${files[@]}"; do
	curl -fsSL --retry 3 -o "$f" "$base/$f"
done
complete || { echo "rulemapx-fetch: a file does not match SHA256SUMS" >&2; exit 1; }
echo "rulemapx-fetch: RuleMapX $version, ${#files[@]} files, signed by $identity" >&2
