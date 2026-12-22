#!/usr/bin/env bash
# Opens, updates or closes the weekly security issue for one kind of scan, so a new
# vulnerability reaches the maintainer as a GitHub issue (labelled "security") without anyone
# reading the scheduled run's log.
#
#   scripts/security-issue.sh govulncheck <govulncheck -format json output>
#   scripts/security-issue.sh trivy <trivy --format json output> <image tag>
#
# govulncheck: only findings whose vulnerable function is reachable from this module count.
# trivy: every vulnerability in the report counts (the scan is already run with
# --ignore-unfixed --severity HIGH,CRITICAL).
#
# With findings: comment on the open issue of that kind, or open one. Without: comment on and
# close any open issue of that kind. One open issue per kind; issues are matched by title among
# open issues labelled "security".
#
# Needs GITHUB_REPOSITORY, GH_TOKEN (issues: write) and, for the run link, GITHUB_SERVER_URL and
# GITHUB_RUN_ID. With DRY_RUN=1 it calls no API: open issues come from the JSON file named by
# OPEN_ISSUES ([{"number":1,"title":"..."}], default none) and the actions are printed.
# Exit status: 0 when the issue was handled (findings or not), 2 on wrong use, 1 on any error.
set -euo pipefail

die() { echo "security-issue: $*" >&2; exit 1; }
usage() { echo "usage: $0 govulncheck FILE | trivy FILE TAG" >&2; exit 2; }

[ $# -ge 2 ] || usage
kind=$1 report=$2
[ -f "$report" ] || die "no report file: $report"

case "$kind" in
govulncheck)
	[ $# -eq 2 ] || usage
	title='govulncheck: reachable vulnerability'
	match_prefix=$title
	# One line per reachable OSV ID, with the module, fixed version and the reachable symbols.
	rows=$(jq -rs '
		[ .[] | select(.finding) | .finding | select(.trace[0].function != null and .trace[0].function != "") ]
		| group_by(.osv)
		| map({osv: .[0].osv,
		       module: .[0].trace[0].module,
		       fixed: (.[0].fixed_version // "none"),
		       symbols: ([ .[] | .trace[0] | ((.receiver // "") as $r | (if $r != "" then $r + "." else "" end) + .function) ] | unique | join(", "))})
		| .[] | "| \(.osv) | \(.module) | \(.fixed) | \(.symbols) |"' "$report") ||
		die "cannot read the govulncheck report"
	header='| ID | Module | Fixed in | Reachable symbols |
|---|---|---|---|'
	intro='govulncheck found vulnerabilities that Mintmark'"'"'s code can reach. Update the module to the fixed version, then release (docs/releasing.md, *When to release*).'
	;;
trivy)
	[ $# -eq 3 ] || usage
	tag=$3
	[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "not a release tag: $tag"
	title="Image scan: fixable High/Critical in $tag"
	match_prefix='Image scan: '
	rows=$(jq -r '
		[ (.Results // [])[] | (.Vulnerabilities // [])[] ]
		| unique_by([.VulnerabilityID, .PkgName, .InstalledVersion])
		| sort_by(.Severity, .PkgName)
		| .[] | "| \(.VulnerabilityID) | \(.PkgName) | \(.InstalledVersion) | \(.FixedVersion // "") | \(.Severity) |"' "$report") ||
		die "cannot read the Trivy report"
	header='| ID | Package | Installed | Fixed in | Severity |
|---|---|---|---|---|'
	intro="The published image \`$tag\` has High or Critical vulnerabilities with a fix available. Update the Debian base image's digest in the Dockerfile, then release (docs/releasing.md, *When to release*)."
	;;
*) usage ;;
esac

run_link=''
if [ -n "${GITHUB_RUN_ID:-}" ]; then
	run_link="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-}/actions/runs/$GITHUB_RUN_ID"
fi
today=$(date -u +%Y-%m-%d)

# Open issues of this kind, by number.
if [ "${DRY_RUN:-}" = 1 ]; then
	open_json=$(cat "${OPEN_ISSUES:-/dev/null}" 2>/dev/null || true)
	[ -n "$open_json" ] || open_json='[]'
else
	[ -n "${GITHUB_REPOSITORY:-}" ] || die "GITHUB_REPOSITORY is not set"
	open_json=$(gh api "repos/$GITHUB_REPOSITORY/issues?state=open&labels=security&per_page=100" \
		--jq '[ .[] | select(.pull_request == null) | {number, title} ]') ||
		die "cannot list open security issues"
fi
mapfile -t open < <(jq -r --arg p "$match_prefix" '.[] | select(.title | startswith($p)) | .number' <<<"$open_json")

api() { # method path [field=value ...]
	if [ "${DRY_RUN:-}" = 1 ]; then
		echo "would: $*"
		return 0
	fi
	local method=$1 path=$2
	shift 2
	local args=()
	for f in "$@"; do args+=(-f "$f"); done
	gh api -X "$method" "repos/$GITHUB_REPOSITORY/$path" "${args[@]}" >/dev/null
}

if [ -n "$rows" ]; then
	body="$intro

$header
$rows

Found $today${run_link:+ by $run_link}."
	count=$(grep -c '^| ' <<<"$rows")
	echo "security-issue: $count finding(s) for $kind"
	if [ ${#open[@]} -gt 0 ]; then
		echo "security-issue: commenting on issue #${open[0]}"
		api POST "issues/${open[0]}/comments" "body=$body"
		# An image issue opened for an older release is renamed for the one now scanned.
		old_title=$(jq -r --argjson n "${open[0]}" '.[] | select(.number == $n) | .title' <<<"$open_json")
		if [ "$old_title" != "$title" ]; then
			echo "security-issue: renaming issue #${open[0]} to \"$title\""
			api PATCH "issues/${open[0]}" "title=$title"
		fi
	else
		echo "security-issue: opening \"$title\""
		if [ "${DRY_RUN:-}" != 1 ]; then
			# The label may not exist yet; creating one that exists is refused, which is fine.
			gh api -X POST "repos/$GITHUB_REPOSITORY/labels" -f name=security -f color=b60205 \
				-f description='A vulnerability report or fix' >/dev/null 2>&1 || true
			gh api -X POST "repos/$GITHUB_REPOSITORY/issues" -f "title=$title" -f "body=$body" \
				-f 'labels[]=security' >/dev/null || die "cannot open the issue"
		else
			echo "would: POST issues title=$title label=security"
			printf '%s\n' "$body"
		fi
	fi
else
	echo "security-issue: no findings for $kind"
	for n in "${open[@]}"; do
		echo "security-issue: closing issue #$n"
		api POST "issues/$n/comments" "body=Clear as of $today${run_link:+ ($run_link)}."
		api PATCH "issues/$n" "state=closed"
	done
fi
