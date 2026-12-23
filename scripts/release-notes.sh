#!/usr/bin/env bash
# Prints CHANGELOG.md's section for one version, for the release notes (docs/releasing.md).
#
#   scripts/release-notes.sh vX.Y.Z
#
# The section is the one headed "## [X.Y.Z]", up to the next "## " heading. Fails when the
# version has no section or the section is empty, so a release is never cut without notes, or when
# an install guide downloads another version, so the guides never lag behind a release.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: scripts/release-notes.sh vX.Y.Z" >&2; exit 2; }
[[ "$1" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]] || { echo "release-notes: '$1' is not vX.Y.Z" >&2; exit 2; }
version=${BASH_REMATCH[1]}
changelog=$(dirname "$0")/../CHANGELOG.md

notes=$(awk -v v="$version" '
	index($0, "## [" v "]") == 1 { on = 1; next }
	on && /^## / { exit }
	on { print }
' "$changelog" | sed -e '/./,$!d')
[ -n "$(printf '%s' "$notes" | tr -d '[:space:]')" ] ||
	{ echo "release-notes: CHANGELOG.md has no section for $version (## [$version] - date)" >&2; exit 1; }
cd "$(dirname "$0")/.."
stale=$(grep -En '^VERSION=[0-9]|--branch v[0-9]' docs/install/*.md docs/getting-started.md |
	grep -Ev "(VERSION=|--branch v)${version//./\\.}([^0-9.]|\$)" || true)
[ -z "$stale" ] ||
	{ printf 'release-notes: these guides download another version than %s:\n%s\n' "$version" "$stale" >&2; exit 1; }
printf '%s\n' "$notes"
