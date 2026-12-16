#!/usr/bin/env bash
# Says whether CI passed on a commit, and refuses to guess.
#
#   scripts/ci-passed.sh OWNER/REPO SHA
#
# Reads the commit's check runs from GitHub (needs gh and GH_TOKEN with checks: read) and exits
# 0 only when each required check (build, test, vulncheck, image) was run by GitHub Actions and
# every latest run of it completed with success. A check that is missing, still running, failed,
# cancelled or skipped, or an API error, exits 1 naming it. The release gate uses it so a tag
# is released only from a main commit that CI already passed, without running CI again.
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 OWNER/REPO SHA" >&2; exit 2; }
repo=$1 sha=$2
required=(build test vulncheck image)

runs=$(gh api "repos/$repo/commits/$sha/check-runs?filter=latest&per_page=100" \
	--jq '.check_runs[] | select(.app.slug == "github-actions") | "\(.name) \(.status) \(.conclusion)"') || {
	echo "ci-passed: cannot read the check runs of $sha" >&2
	exit 1
}
bad=0
for name in "${required[@]}"; do
	lines=$(awk -v n="$name" '$1 == n' <<<"$runs")
	if [ -z "$lines" ]; then
		echo "ci-passed: $name has not run on $sha" >&2
		bad=1
	elif grep -qv " completed success$" <<<"$lines"; then
		echo "ci-passed: $name did not pass on $sha: $(tr '\n' ';' <<<"$lines")" >&2
		bad=1
	fi
done
exit "$bad"
