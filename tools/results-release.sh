#!/usr/bin/env bash
# Publishes the signed results of a measurement as a GitHub release of its
# own (RELEASING.md, "The baseline measurement"). Its tag is
# results-<measured release>-<date of the measurement>.
#
#   tools/results-release.sh check v1.0.0 2026-01-31
#   tools/results-release.sh create v1.0.0 <dir>/gobreakx-results-1.0.0-2026-01-31.json <commit>
#
# check   fails if that tag or release exists.
# create  does the same check with the date in the file name, then creates
#         the release with the results file, its .sigstore.json bundle and
#         the .md summary. The new tag points to <commit>, the commit of main
#         that the measurement ran on. The release is not marked as the
#         latest one.
#
# Nothing is ever replaced. GBX_REPO (owner/name) and GITHUB_SERVER_URL
# select the repository; for create, gh must be able to write to it.
set -euo pipefail

fail() {
	echo "results-release: $*" >&2
	exit 1
}

usage="usage: results-release.sh check <tag> <date> | create <tag> <results file> <commit>"
command=${1:?$usage}
tag=${2:?$usage}
[[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "'$tag' is not vX.Y.Z"
repo=${GBX_REPO:-synt0x-lab/gobreakx-vulnerable-go-web-app}
url=${GITHUB_SERVER_URL:-https://github.com}/$repo

# set_name sets name, the tag of the results release, from the date.
set_name() {
	[[ $1 =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ && $(date -d "$1" +%F 2>/dev/null) == "$1" ]] || fail "'$1' is not a date (YYYY-MM-DD)"
	name=results-$tag-$1
}

# check_new stops if the tag or the release exists. Both are lists, so that
# a failed request is not taken for "does not exist". Drafts are listed only
# for a token that may write.
check_new() {
	local tags releases
	tags=$(gh api "repos/$repo/git/matching-refs/tags/$name" --jq '.[].ref') || fail "cannot read the tags of $repo"
	releases=$(gh api --paginate "repos/$repo/releases?per_page=100" --jq '.[].tag_name') || fail "cannot read the releases of $repo"
	if grep -Fxq "$name" <<<"$releases"; then
		fail "the release $name exists already (or a draft of it); published results are never replaced"
	fi
	if grep -Fxq "refs/tags/$name" <<<"$tags"; then
		fail "the tag $name exists already; published results are never replaced"
	fi
}

case $command in
check)
	set_name "${3:?$usage}"
	check_new
	echo "results-release: $name does not exist yet" >&2
	;;
create)
	file=${3:?$usage}
	commit=${4:?$usage}
	base=$(basename "$file")
	prefix=gobreakx-results-${tag#v}-
	[[ $base == "$prefix"*.json ]] || fail "'$base' is not $prefix<date>.json"
	day=${base#"$prefix"}
	day=${day%.json}
	set_name "$day"
	[[ $commit =~ ^[0-9a-f]{40}$ ]] || fail "'$commit' is not a full commit hash"
	files=("$file" "$file.sigstore.json" "${file%.json}.md")
	for f in "${files[@]}"; do
		[[ -s $f ]] || fail "$f is missing or empty"
	done
	check_new
	notes="Scanner results for [GoBreakX $tag]($url/releases/tag/$tag), measured on $day.

- \`${base%.json}.md\`: the summary
- \`$base\`: the full results
- \`$base.sigstore.json\`: the signature of the full results

[Verifying a results file]($url/blob/$commit/RELEASING.md#verifying-a-results-file) shows how to check the signature and that the results belong to that release."
	gh release create "$name" --repo "$repo" --target "$commit" --latest=false \
		--title "Results: GoBreakX $tag, $day" --notes "$notes" "${files[@]}" ||
		fail "$name was not published; RELEASING.md, \"The baseline measurement\", says how to publish the signed files by hand"
	;;
*) fail "$usage" ;;
esac
