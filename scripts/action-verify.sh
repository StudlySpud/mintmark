#!/usr/bin/env bash
# The Mintmark GitHub Action's script (action.yml; contracts/action.md of milestone 7).
# Downloads one exact Mintmark release, checks it, and runs `mintmark verify --base` on the
# checked-out repository. Nothing here trusts the download until both checks pass:
#   1. checksums.txt carries a keyless signature from Mintmark's own release workflow at that
#      exact tag (cosign verify-blob, pinned identity and issuer);
#   2. the archive's SHA-256 is the one checksums.txt lists.
#
# Inputs come from the environment, set by action.yml:
#   MM_VERSION  the release, exactly vX.Y.Z (required)
#   MM_BASE     a full ref (refs/...) or a 40-hex commit to verify against (optional)
#   MM_PATH     the repository root (default .)
#   GH_TOKEN    the token for the download only (never printed)
# and from GitHub Actions: GITHUB_EVENT_NAME, GITHUB_EVENT_PATH, GITHUB_BASE_REF,
# GITHUB_REPOSITORY, RUNNER_OS, RUNNER_ARCH, RUNNER_TEMP, GITHUB_OUTPUT.
set -euo pipefail

mintmark_repo=StudlySpud/mintmark
issuer=https://token.actions.githubusercontent.com

fail() { echo "::error::mintmark: $*" >&2; exit 1; }

version=${MM_VERSION:-}
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "version must be an exact release, vX.Y.Z (got '${version}')"
v=${version#v}
identity="https://github.com/$mintmark_repo/.github/workflows/release.yml@refs/tags/$version"

case "${RUNNER_OS:-}" in
Linux) os=linux ;;
macOS) os=darwin ;;
*) fail "runner OS '${RUNNER_OS:-}' is not supported: use a Linux or macOS runner" ;;
esac
case "${RUNNER_ARCH:-}" in
X64) arch=amd64 ;;
ARM64) arch=arm64 ;;
*) fail "runner architecture '${RUNNER_ARCH:-}' is not supported: use amd64 or arm64" ;;
esac
archive="mintmark_${v}_${os}_${arch}.tar.gz"

work="${RUNNER_TEMP:?}/mintmark-action"
rm -rf "$work" && mkdir -p "$work"

# Download. A private Mintmark repository needs the token input; say so when access fails.
if ! gh release download "$version" --repo "$mintmark_repo" --dir "$work" \
	-p checksums.txt -p checksums.txt.sigstore.json -p "$archive" >"$work/download.log" 2>&1; then
	sed 's/^/  /' "$work/download.log" >&2
	fail "could not download Mintmark $version. If the Mintmark repository is private, pass a read-only token in the action's 'token' input (docs/install/ci.md)."
fi
# The token was for the download only: nothing after this, verify and Git included, sees it.
unset GH_TOKEN GITHUB_TOKEN

# 1. The signature on checksums.txt is Mintmark's release workflow at exactly this tag.
cosign verify-blob "$work/checksums.txt" --bundle "$work/checksums.txt.sigstore.json" \
	--certificate-identity "$identity" --certificate-oidc-issuer "$issuer" >/dev/null 2>"$work/cosign.log" || {
	sed 's/^/  /' "$work/cosign.log" >&2
	fail "checksums.txt for $version is not signed by Mintmark's release workflow: not running it"
}

# 2. The archive is the one checksums.txt lists.
want=$(awk -v f="$archive" '$2 == f { print $1 }' "$work/checksums.txt")
[[ "$want" =~ ^[0-9a-f]{64}$ ]] || fail "checksums.txt lists no $archive"
if command -v sha256sum >/dev/null; then
	got=$(sha256sum "$work/$archive" | awk '{print $1}')
else
	got=$(shasum -a 256 "$work/$archive" | awk '{print $1}')
fi
[ "$got" = "$want" ] || fail "$archive does not match checksums.txt: not running it"

tar -xzf "$work/$archive" -C "$work" mintmark
mm="$work/mintmark"
reported=$("$mm" version --json)
case "$reported" in
*"\"version\":\"$version\""*) ;;
*) fail "the binary reports $reported, not $version" ;;
esac

cd "${MM_PATH:-.}"
[ "$(git rev-parse --is-shallow-repository)" = false ] ||
	fail "the checkout is shallow: set fetch-depth: 0 on actions/checkout, so the base is there to compare with"

base=${MM_BASE:-}
if [ -n "$base" ]; then
	[[ "$base" =~ ^refs/[A-Za-z0-9._/-]+$ || "$base" =~ ^[0-9a-f]{40}$ ]] ||
		fail "base must be a full ref (refs/heads/main, refs/remotes/origin/main) or a full commit id, not '$base'"
else
	case "${GITHUB_EVENT_NAME:-}" in
	pull_request | pull_request_target)
		[ -n "${GITHUB_BASE_REF:-}" ] || fail "no base branch in the pull request event"
		base="refs/remotes/origin/$GITHUB_BASE_REF"
		git rev-parse --verify --quiet "$base^{commit}" >/dev/null ||
			git fetch --no-tags --quiet origin "+refs/heads/$GITHUB_BASE_REF:$base" ||
			fail "could not fetch the base branch $GITHUB_BASE_REF"
		;;
	push)
		base=$(jq -r '.before // empty' "${GITHUB_EVENT_PATH:?}")
		[[ "$base" =~ ^[0-9a-f]{40}$ ]] || fail "the push event has no previous commit"
		[ "$base" != 0000000000000000000000000000000000000000 ] ||
			fail "this push creates a new branch, so there is no previous commit to compare with: set the 'base' input (for example refs/remotes/origin/main)"
		git cat-file -e "$base^{commit}" 2>/dev/null ||
			fail "the previous commit $base is not in the checkout (a force-push?): set the 'base' input"
		;;
	*) fail "on '${GITHUB_EVENT_NAME:-}' events set the 'base' input: the ref to compare with" ;;
	esac
fi

echo "mintmark $version (signature and checksum checked): verify --base $base"
set +e
"$mm" verify --base "$base" --repository "${GITHUB_REPOSITORY:?}"
status=$?
set -e
if [ -n "${GITHUB_OUTPUT:-}" ]; then
	if [ $status -eq 0 ]; then echo "result=pass" >>"$GITHUB_OUTPUT"; else echo "result=fail" >>"$GITHUB_OUTPUT"; fi
fi
exit $status
