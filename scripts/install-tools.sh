#!/usr/bin/env bash
# Installs the pinned tools Mintmark's tests need, sops, age and govulncheck, and makes sure
# ssh-keygen is present. (The Go tests make age keys with the age Go library, which comes with
# SOPS and is verified by Go's checksum database; the age binaries are for the local test kit,
# examples/local/, and its test.) Used by CI, by contributors, and by the setup script of a
# Claude cloud environment for this repository.
#
#   scripts/install-tools.sh [--prefix DIR] [--link-go]
#   scripts/install-tools.sh --sops-only [--prefix DIR]
#
# DIR defaults to /usr/local/bin as root, otherwise ~/.local/bin; it must be on PATH.
# --link-go also links `go` and `gofmt` from the Go toolchain go.mod pins into DIR, for machines
# whose own Go is older (govulncheck must run with the Go it was built with). DIR must then come
# before the older Go on PATH.
# --sops-only installs only sops, at its pinned version and checksum: what a deploy host needs
# beside mintmark for `mintmark render` (no Go there, so no govulncheck); for a Komodo Periphery
# container, give the folder bind-mounted into it, e.g. --prefix /opt/mintmark/bin.
# Linux on amd64 or arm64 only. Safe to run again: a tool already at its pinned version is kept.
#
# Every download is checked against a SHA-256 pinned here. When Renovate raises a version, CI
# fails on the checksum until a person pins the new sums: that is deliberate, so no new binary
# is trusted without someone looking at it.
#   - sops: run scripts/update-tool-sums.sh after a version change; it takes the sums from the
#     release's own checksums file, checks the downloads match, and rewrites them below.
#   - age: publishes no checksum file, only Sigsum proofs (age-*.tar.gz.proof). After a
#     version change, check the new archives' proofs as age's release notes describe, then pin
#     their sums below by hand.
#   - govulncheck: built with `go install`, which checks the module against Go's checksum
#     database (sum.golang.org), so no sum is pinned here.
set -euo pipefail

# renovate: datasource=github-releases depName=getsops/sops extractVersion=^v(?<version>.*)$
SOPS_VERSION=3.13.3
SOPS_SHA256_LINUX_AMD64=e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
SOPS_SHA256_LINUX_ARM64=53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77

# renovate: datasource=github-releases depName=FiloSottile/age extractVersion=^v(?<version>.*)$
AGE_VERSION=1.4.0
AGE_SHA256_LINUX_AMD64=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd
AGE_SHA256_LINUX_ARM64=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436

# renovate: datasource=go depName=golang.org/x/vuln
GOVULNCHECK_VERSION=v1.11.0

die() { echo "install-tools: $*" >&2; exit 1; }

prefix=""
link_go=false
sops_only=false
while [ $# -gt 0 ]; do
	case "$1" in
	--prefix)
		[ $# -ge 2 ] || die "--prefix needs a directory"
		prefix=$2
		shift 2
		;;
	--link-go)
		link_go=true
		shift
		;;
	--sops-only)
		sops_only=true
		shift
		;;
	*) die "unknown argument: $1" ;;
	esac
done
! { $sops_only && $link_go; } || die "--link-go is for a development machine, not with --sops-only"
if [ -z "$prefix" ]; then
	if [ "$(id -u)" -eq 0 ]; then prefix=/usr/local/bin; else prefix=$HOME/.local/bin; fi
fi
mkdir -p "$prefix"

[ "$(uname -s)" = Linux ] || die "only Linux is supported, not $(uname -s)"
case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "unsupported architecture: $(uname -m)" ;;
esac
case "$arch" in
amd64) sops_sha256=$SOPS_SHA256_LINUX_AMD64 age_sha256=$AGE_SHA256_LINUX_AMD64 ;;
arm64) sops_sha256=$SOPS_SHA256_LINUX_ARM64 age_sha256=$AGE_SHA256_LINUX_ARM64 ;;
esac

for cmd in curl sha256sum; do
	command -v "$cmd" >/dev/null || die "$cmd is required"
done
$sops_only || command -v tar >/dev/null || die "tar is required"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# fetch URL FILE SHA256: download URL to FILE and check its SHA-256.
fetch() {
	curl -fsSL --retry 3 -o "$2" "$1" || die "download failed: $1"
	echo "$3  $2" | sha256sum -c --quiet - || die "checksum mismatch for $1"
}

# sops
if [ "$("$prefix/sops" --version --disable-version-check 2>/dev/null | head -n1)" = "sops $SOPS_VERSION" ]; then
	echo "sops $SOPS_VERSION already installed"
else
	fetch "https://github.com/getsops/sops/releases/download/v$SOPS_VERSION/sops-v$SOPS_VERSION.linux.$arch" \
		"$work/sops" "$sops_sha256"
	install -m 0755 "$work/sops" "$prefix/sops"
	echo "installed sops $SOPS_VERSION"
fi

if $sops_only; then
	case ":$PATH:" in
	*":$prefix:"*) ;;
	*) echo "note: $prefix is not on PATH; mintmark render runs sops by name, so if render runs on this host, add it to PATH (for Komodo, the Periphery container's PATH, as the operator guide shows)" ;;
	esac
	exit 0
fi

# age and age-keygen
if [ "$("$prefix/age-keygen" --version 2>/dev/null)" = "v$AGE_VERSION" ] &&
	[ "$("$prefix/age" --version 2>/dev/null)" = "v$AGE_VERSION" ]; then
	echo "age $AGE_VERSION already installed"
else
	fetch "https://github.com/FiloSottile/age/releases/download/v$AGE_VERSION/age-v$AGE_VERSION-linux-$arch.tar.gz" \
		"$work/age.tar.gz" "$age_sha256"
	tar -xzf "$work/age.tar.gz" -C "$work" age/age age/age-keygen
	install -m 0755 "$work/age/age" "$prefix/age"
	install -m 0755 "$work/age/age-keygen" "$prefix/age-keygen"
	echo "installed age $AGE_VERSION"
fi

# govulncheck
command -v go >/dev/null || die "go is required to install govulncheck"
# Built with the Go toolchain go.mod pins: govulncheck must be built with the same Go it
# analyses, and the build is then reproducible.
toolchain=$(sed -n 's/^toolchain //p' "$(dirname "$0")/../go.mod")
[ -n "$toolchain" ] || die "no toolchain line in go.mod"
if "$prefix/govulncheck" -version 2>/dev/null | grep -q "^Scanner: govulncheck@$GOVULNCHECK_VERSION\$" &&
	[ "$(go version "$prefix/govulncheck" 2>/dev/null | awk '{print $2}')" = "$toolchain" ]; then
	echo "govulncheck $GOVULNCHECK_VERSION ($toolchain) already installed"
else
	# Built outside any module, so the repository's go.mod does not affect the build.
	(cd "$work" && GOTOOLCHAIN=$toolchain GOBIN=$prefix go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION")
	echo "installed govulncheck $GOVULNCHECK_VERSION"
fi

# go and gofmt from the pinned toolchain, on request
if $link_go; then
	goroot=$(cd "$(dirname "$0")/.." && GOTOOLCHAIN=$toolchain go env GOROOT)
	[ -x "$goroot/bin/go" ] || die "pinned Go not found at $goroot"
	ln -sf "$goroot/bin/go" "$prefix/go"
	ln -sf "$goroot/bin/gofmt" "$prefix/gofmt"
	echo "linked go and gofmt ($toolchain) into $prefix"
fi

# ssh-keygen: the operating system's own, as on deploy hosts. Not pinned.
if command -v ssh-keygen >/dev/null; then
	echo "ssh-keygen present"
elif [ "$(id -u)" -eq 0 ] && command -v apt-get >/dev/null; then
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-client >/dev/null ||
		{ apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-client >/dev/null; } ||
		die "could not install openssh-client"
	echo "installed ssh-keygen (openssh-client)"
else
	die "ssh-keygen is missing: install your system's OpenSSH client"
fi

case ":$PATH:" in
*":$prefix:"*) ;;
*) echo "note: $prefix is not on PATH; add it before running the tests" ;;
esac
