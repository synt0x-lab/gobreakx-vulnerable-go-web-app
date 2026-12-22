#!/usr/bin/env bash
# Runs the pinned ZAP API scan and Nuclei against both builds in the
# Compose environment and writes runs.json for gbx-score (formats zap-json
# and nuclei-jsonl).
#
#   tools/bench-dast.sh <version> <out-dir> [<images file>]
#
# Without an images file, both builds are built from the author tree. With
# the images file of a release (images_<version>.txt, after
# tools/results-fetch.sh has verified it), the released images are run by
# digest, with deploy/compose.yaml and api/openapi.yaml from the released
# vulnerable tree in dist/release: the measured application is the
# released one.
#
# The scanners run on the environment's internal network only (no internet
# access, nothing published on the host) and sign in with an organizer's API
# token. Nuclei runs twice: its DAST templates fuzz the operations of
# api/openapi.yaml, and its default templates probe the base URL.
#
# ZAP runs with -silent: zap-api-scan.py then neither updates the add-ons
# of the image nor installs pscanrulesBeta, so the pinned image digest pins
# the rules. A hook (tools/zap-hooks.py) reads the add-ons of the scanning
# ZAP instance from its API; they go to runs.json (addons: id, version,
# status) and from there to the results file. Without that list the
# measurement stops.
#
# Nuclei finds the templates and their .nuclei-ignore where the engine
# looks for them. Mounted anywhere else, it refuses templates with payload
# files and does not apply the ignore list, so it runs neither its default
# nor its -dast set. The number of loaded templates is checked after each
# scan; another number stops the measurement (ADR-0021).
set -euo pipefail

version=${1:?version}
out=$(realpath -m "${2:?out dir}")
repo=$(cd "$(dirname "$0")/.." && pwd)
zap_version=2.17.1
zap_image=zaproxy/zap-stable:${zap_version}@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
# Nuclei v3.11.1 (2026-08-08) and nuclei-templates v10.5.3 (2026-11-27), the
# newest releases at least 14 days old on 2026-12-15. The template archive
# is GitHub's source tarball of the tag, checked against its SHA-256.
nuclei_version=3.11.1
nuclei_image=projectdiscovery/nuclei:v${nuclei_version}@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
templates_version=10.5.3
templates_sha256=6a4b0670b52c5186391ed41bbe26de5f14a682aa7dc37aa9bec6e896accf2be5
# Templates the engine loads from the intact template directory; update them
# with the pins above. (RuleMapX counts 11583 for the default set: the engine
# also counts three global-matchers templates that do not run.)
templates_default=11586
templates_dast=54
images=${3:-}
release="$repo/dist/release"
target=""
if [[ -n $images ]]; then
	images=$(realpath "$images")
	src=$(mktemp -d)
	trap 'rm -rf "$src"' EXIT
	tar -xzf "$release/gobreakx-$version-vulnerable-src.tar.gz" -C "$src"
	tree="$src/gobreakx-$version"
	image_ref() { awk -v n="$1" '$1 == n { print $2 }' "$images"; }
	declare -A image=([vulnerable]=$(image_ref gobreakx) [secure]=$(image_ref gobreakx-secure))
	for v in vulnerable secure; do
		[[ ${image[$v]} == *@sha256:* ]] || { echo "bench-dast: no $v image pinned by digest in $images" >&2; exit 1; }
	done
	target="; released images ${image[vulnerable]} and ${image[secure]}"
else
	tree=$repo
fi
compose=(docker compose -f "$tree/deploy/compose.yaml")
network=gobreakx_internal
mkdir -p "$out/zap" "$out/nuclei"
chmod 0777 "$out/zap" "$out/nuclei" # the containers write as their own users

templates="$repo/.tools/nuclei-templates-$templates_version"
if [[ ! -d $templates ]]; then
	archive="$repo/.tools/nuclei-templates-$templates_version.tar.gz"
	mkdir -p "$repo/.tools"
	curl -fsSL -o "$archive" "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/tags/v$templates_version"
	echo "$templates_sha256  $archive" | sha256sum --check --quiet
	mkdir -p "$templates"
	tar -xzf "$archive" -C "$templates" --strip-components=1
fi
# The OpenAPI file names the server as localhost; inside the network the
# application is http://app:8080.
sed 's#url: http://localhost:8080#url: http://app:8080#' "$tree/api/openapi.yaml" >"$out/nuclei/openapi.yaml"

declare -A seconds nuclei_seconds addons

# wait_up waits until the application answers through the edge proxy.
# Compose's --wait is not used: some Compose releases fail it for services
# whose healthcheck is disabled (edge, partner), others accept it.
wait_up() {
	if ! curl -fsS -o /dev/null --retry 90 --retry-delay 2 --retry-all-errors --max-time 5 \
		http://127.0.0.1:8080/api/v1/events; then
		echo "bench-dast: the $1 build did not answer on 127.0.0.1:8080" >&2
		"${compose[@]}" ps -a >&2
		"${compose[@]}" logs --no-color --tail 50 app edge >&2
		exit 1
	fi
}

docker compose version >&2

# nuclei_scan <expected templates> <arguments...> runs one Nuclei scan and
# stops the measurement unless exactly the expected number of templates was
# loaded and none was refused.
nuclei_scan() {
	local want=$1 log loaded refused
	shift
	log=$(mktemp)
	if ! docker run --rm --network "$network" -w /w -v "$out/nuclei:/w:rw" \
		-v "$templates:/root/nuclei-templates:ro" \
		-v "$templates/.nuclei-ignore:/root/.config/nuclei/.nuclei-ignore:ro" \
		"$nuclei_image" -t /root/nuclei-templates -duc -no-color "$@" >"$log" 2>&1; then
		tail -n 20 "$log" >&2
		rm -f "$log"
		echo "bench-dast: nuclei failed" >&2
		exit 1
	fi
	loaded=$(sed -n 's/.*Templates loaded for current scan: \([0-9][0-9]*\).*/\1/p' "$log")
	refused=$(grep -c 'Could not parse template' "$log" || true)
	if [[ $loaded != "$want" || $refused != 0 ]]; then
		grep -m 5 -E 'Could not (parse template|read nuclei-ignore)' "$log" >&2 || true
		rm -f "$log"
		echo "bench-dast: nuclei loaded '$loaded' templates and refused $refused, want $want and 0" >&2
		exit 1
	fi
	rm -f "$log"
	echo "bench-dast: nuclei loaded $loaded templates" >&2
}

# zap_options returns the ZAP options: -silent (no add-on update or
# install, see above) and a replacer rule that adds the bearer token to
# every request.
zap_options() {
	local r=replacer.full_list\(0\)
	printf '%s ' \
		"-silent" \
		"-config $r.description=auth" \
		"-config $r.enabled=true" \
		"-config $r.matchtype=REQ_HEADER" \
		"-config $r.matchstr=Authorization" \
		"-config $r.regex=false" \
		"-config '$r.replacement=Bearer $1'"
}

for variant in vulnerable secure; do
	tags=""
	[[ $variant == secure ]] && tags=secure
	echo "bench-dast: starting the $variant build" >&2
	if [[ -n $images ]]; then
		# Compose names the image ${GBX_IMAGE}:${GBX_TAG}; split at the
		# digest's colon, that is <name>@sha256 and <hex>.
		ref=${image[$variant]}
		GBX_IMAGE=${ref%:*} GBX_TAG=${ref##*:} "${compose[@]}" up -d --no-build --pull missing >&2
	else
		GBX_TAGS=$tags GBX_TAG=dev${tags:+-$tags} "${compose[@]}" up -d --build >&2
	fi
	wait_up "$variant"

	jar=$(mktemp)
	curl -fsS -c "$jar" -H 'Content-Type: application/json' \
		-d '{"email":"alice@example.org","password":"breakpoint-demo"}' \
		http://127.0.0.1:8080/api/v1/session >/dev/null
	token=$(curl -fsS -b "$jar" -X POST -H 'Origin: http://127.0.0.1:8080' \
		http://127.0.0.1:8080/api/v1/tokens | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
	rm -f "$jar"

	cp "$tree/api/openapi.yaml" "$out/zap/openapi.yaml"
	cp "$repo/tools/zap-hooks.py" "$out/zap/zap-hooks.py"
	rm -f "$out/zap/zap-addons.json"
	start=$(date +%s.%N)
	# Exit codes 1 and 2 only report alerts.
	# Python must not cache the hook's bytecode: __pycache__ would belong to
	# the container's user, and the cleanup below could not delete it where
	# that is not the user running this script (GitHub's runners).
	docker run --rm --network "$network" -e PYTHONDONTWRITEBYTECODE=1 \
		-v "$out/zap:/zap/wrk:rw" \
		"$zap_image" zap-api-scan.py -t /zap/wrk/openapi.yaml -f openapi \
		-O http://app:8080 -J "zap-$variant.json" -I --hook /zap/wrk/zap-hooks.py -z "$(zap_options "$token")" >&2 || {
		rc=$?
		[[ $rc -le 2 ]] || exit "$rc"
	}
	seconds[$variant]=$(python3 -c "import sys; print(round(float(sys.argv[2]) - float(sys.argv[1]), 1))" "$start" "$(date +%s.%N)")
	mv "$out/zap/zap-$variant.json" "$out/zap-$variant.json"
	if ! addons[$variant]=$(python3 - "$out/zap/zap-addons.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert isinstance(a, list) and a, "no add-ons"
for e in a:
    assert set(e) == {"id", "version", "status"} and e["id"] and e["version"], e
    assert e["status"] in ("release", "beta", "alpha"), e
assert [e["id"] for e in a] == sorted({e["id"] for e in a}), "ids not sorted or not unique"
print(json.dumps(a, separators=(",", ":")))
PY
	); then
		echo "bench-dast: no add-on list of the ZAP instance for the $variant build" >&2
		exit 1
	fi

	echo "bench-dast: nuclei on the $variant build" >&2
	rm -f "$out/nuclei/"*.jsonl
	start=$(date +%s.%N)
	# Values for the path parameters are the examples of api/openapi.yaml.
	# Nuclei's OpenAPI input drops an optional parameter that has no value,
	# so the optional query parameters get one too (q, page, per_page, and
	# sort, whose example is the attendee list's); X-Signature stays unset,
	# as a client that does not sign would send it.
	nuclei_scan "$templates_dast" -H "Authorization: Bearer $token" -l /w/openapi.yaml -im openapi -dast \
		-var org=breakpoint -var eventId=1 -var ticketId=1 -var userId=4 -var name=fuzzing-intro.md \
		-var q=fuzzing -var page=1 -var per_page=10 -var sort=name \
		-jsonl -o /w/dast.jsonl
	nuclei_scan "$templates_default" -H "Authorization: Bearer $token" -u http://app:8080 -jsonl -o /w/default.jsonl
	nuclei_seconds[$variant]=$(python3 -c "import sys; print(round(float(sys.argv[2]) - float(sys.argv[1]), 1))" "$start" "$(date +%s.%N)")
	# Nuclei writes no file when nothing matched.
	cat "$out/nuclei/"*.jsonl >"$out/nuclei-$variant.json" 2>/dev/null || true
	"${compose[@]}" down >&2
done
# Both scans ran from the same image with -silent: the add-ons must agree.
if [[ ${addons[vulnerable]} != "${addons[secure]}" ]]; then
	echo "bench-dast: the ZAP add-ons differ between the two scans" >&2
	exit 1
fi

commit=$(tar -xOzf "$release/gobreakx-$version-groundtruth.tar.gz" groundtruth.json |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["commit"])')
cat >"$out/runs.json" <<EOF
{
  "version": "$version",
  "commit": "$commit",
  "date": "$(date -u +%F)",
  "tools": [
    {
      "name": "zap",
      "class": "dast",
      "version": "$zap_version",
      "digest": "${zap_image#*@}",
      "image": "$zap_image",
      "config": "API scan of api/openapi.yaml, default policy, the add-ons of the image (-silent: no add-on update or install), organizer API token$target",
      "format": "zap-json",
      "command": "zap-api-scan.py -t openapi.yaml -f openapi -O http://app:8080 -J <report> -I --hook zap-hooks.py -z '-silent <replacer rule: Authorization: Bearer <token>>'",
      "addons": ${addons[vulnerable]},
      "ruleMapX": { "tool": "zap", "toolVersion": "$zap_version", "runs": [ { "run": "openapi", "configuration": "api-scan" } ] },
      "scanRoot": "",
      "durationSeconds": { "vulnerable": ${seconds[vulnerable]}, "secure": ${seconds[secure]} },
      "sarif": { "vulnerable": "zap-vulnerable.json", "secure": "zap-secure.json" }
    },
    {
      "name": "nuclei",
      "class": "dast",
      "version": "$nuclei_version",
      "digest": "${nuclei_image#*@}",
      "image": "$nuclei_image",
      "config": "nuclei-templates v$templates_version (sha256:$templates_sha256): $templates_dast DAST templates on the OpenAPI operations, $templates_default default templates on the base URL, the templates' .nuclei-ignore applied; organizer API token$target",
      "format": "nuclei-jsonl",
      "ruleCWE": { "go-pprof-debug": [489], "debug-vars": [489], "sqli-error-based": [89] },
      "ruleMapX": {
        "tool": "nuclei",
        "toolVersion": "$templates_version",
        "sources": { "nuclei": "$nuclei_version" },
        "runs": [ { "run": "openapi", "configuration": "dast" }, { "run": "base-url", "configuration": "default" } ]
      },
      "command": "nuclei -t <templates> -l openapi.yaml -im openapi -dast -var <path examples and optional query values> -H <token> -jsonl; nuclei -t <templates> -u http://app:8080 -H <token> -jsonl",
      "scanRoot": "",
      "durationSeconds": { "vulnerable": ${nuclei_seconds[vulnerable]}, "secure": ${nuclei_seconds[secure]} },
      "sarif": { "vulnerable": "nuclei-vulnerable.json", "secure": "nuclei-secure.json" }
    }
  ]
}
EOF
rm -rf "$out/zap" "$out/nuclei"
echo "bench-dast: wrote $out/runs.json" >&2
