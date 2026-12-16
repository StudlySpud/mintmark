#!/usr/bin/env bash
# Says whether an image tag exists in its registry, and refuses to guess.
#
#   scripts/image-tag-state.sh IMAGE:TAG
#
# Prints "present" or "absent" and exits 0. Any answer it cannot be sure of (registry refused,
# outage, rate limit) exits 1 with the registry's message, so a check built on it fails closed:
# the release workflow never takes "could not tell" for "this version is unused".
#
# "absent" is printed only when the registry says the tag is not found, or, when the registry
# refuses to say anything about the repository, when GitHub's packages API (path in
# PACKAGE_API, e.g. users/OWNER/packages/container/NAME; needs gh and GH_TOKEN) answers 404:
# the package has never been published, so none of its tags exist. That is the first release.
set -euo pipefail

[ $# -eq 1 ] && [[ $1 == *:* ]] || { echo "usage: $0 IMAGE:TAG" >&2; exit 2; }
ref=$1

if err=$(docker buildx imagetools inspect "$ref" 2>&1 >/dev/null); then
	echo present
	exit 0
fi
case "$err" in
*": not found"* | *"manifest unknown"* | *MANIFEST_UNKNOWN* | *NAME_UNKNOWN*)
	echo absent
	exit 0
	;;
esac
if [ -n "${PACKAGE_API:-}" ] && [[ $err == *denied* || $err == *403* || $err == *unauthorized* ]]; then
	if api_err=$(gh api "$PACKAGE_API" 2>&1 >/dev/null); then
		: # the package exists, so the registry's refusal is not an answer
	elif [[ $api_err == *"HTTP 404"* ]]; then
		echo absent
		exit 0
	fi
fi
echo "image-tag-state: cannot tell whether $ref exists: $err" >&2
exit 1
