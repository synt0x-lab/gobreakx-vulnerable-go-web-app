#!/usr/bin/env bash
# Regenerates the vulnerable tree's go.mod and go.sum
# (cases/VA-DEP-01/files/go.vuln.{mod,sum}): the author go.mod with the
# dependency versions of the SCA cases, tidied against the exported
# vulnerable tree. Run it after `task export` whenever go.mod or the
# imports change.
#
#   tools/vuln-deps.sh
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
tree=$repo/dist/export/vulnerable
files=$repo/cases/VA-DEP-01/files
[ -f "$tree/go.mod" ] || { echo "run task export first" >&2; exit 2; }
mkdir -p "$files"

# The versions of the SCA cases. goose is held back with them because its
# current release requires the fixed jwt; interpolate matches that goose.
pins=(
  github.com/golang-jwt/jwt/v5@v5.2.1
  github.com/coreos/go-oidc/v3@v3.12.0
  github.com/go-jose/go-jose/v4@v4.0.4
  golang.org/x/oauth2@v0.26.0
  github.com/mfridman/interpolate@v0.0.2
)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$tree/." "$work"
cp "$repo/go.mod" "$repo/go.sum" "$work/" # the author files, not a previous override
cd "$work"
sed -i '/gbx:VA-/d' go.mod
go get "${pins[@]}" 2>&1 | grep -v '^go: downloading' || true
go mod tidy
go build ./...

# Markers: each sink is the requirement line of the case's module.
awk '
  /^\tgithub.com\/golang-jwt\/jwt\/v5 /  { print "\t// gbx:VA-DEP-01 sink" }
  /^\tgolang.org\/x\/oauth2 /            { print "\t// gbx:VA-DEP-02 sink" }
  /^\tgithub.com\/go-jose\/go-jose\/v4 / { print "\t// gbx:VA-DEP-03 sink" }
  { print }
' go.mod > "$files/go.vuln.mod"
cp go.sum "$files/go.vuln.sum"
echo "wrote $files/go.vuln.mod and go.vuln.sum"
