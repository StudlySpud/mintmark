#!/usr/bin/env bash
# Installs the pinned tools Mintmark's tests need, sops, age and govulncheck, and makes sure
# ssh-keygen is present, with one that makes post-quantum keys for the tests (ssh-keygen-pq). (The Go tests make age keys with the age Go library, which comes with
# SOPS and is verified by Go's checksum database; the age binaries are for the local test kit,
# examples/local/, and its test.) Used by CI, by contributors, and by the setup script of a
# Claude cloud environment for this repository.
#
#   scripts/install-tools.sh [--prefix DIR] [--link-go]
#   scripts/install-tools.sh --sops-only [--prefix DIR]
#   scripts/install-tools.sh --user-tools [--prefix DIR]
#   scripts/install-tools.sh --release-tools [--prefix DIR]
#
# DIR defaults to /usr/local/bin as root, otherwise ~/.local/bin; it must be on PATH.
# --link-go also links `go` and `gofmt` from the Go toolchain go.mod pins into DIR, for machines
# whose own Go is older (govulncheck must run with the Go it was built with). DIR must then come
# before the older Go on PATH.
# --sops-only installs only sops, at its pinned version and checksum: what a deploy host needs
# beside mintmark for `mintmark render` (no Go there, so no govulncheck); for a Komodo Periphery
# container, give the folder bind-mounted into it, e.g. --prefix /opt/mintmark/bin.
# --user-tools installs only sops and age: what an operator's workstation and the local test kit
# need beside mintmark (no Go, so no govulncheck). It ships in each release archive for this.
# --release-tools installs only the release and scanning tools: GoReleaser, Syft (which
# GoReleaser runs for SBOMs), cosign, Trivy and gitleaks. The release workflow, the weekly image
# scan and a maintainer cutting or checking a release use them; the tests need none of them.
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
#   - goreleaser, syft, cosign, trivy, gitleaks: scripts/update-tool-sums.sh takes their sums
#     from each release's checksums file too. For Trivy it also checks that checksums file's
#     keyless signature against Trivy's release workflow, since a Trivy release was forged in
#     March 2026 (CVE-2026-33634): a person reviews and commits the new sums.
#   - ssh-keygen-pq: no version for Renovate to raise. The sums are those in the Packages index of
#     Debian's trixie-backports, which Debian signs. It goes once CI's own OpenSSH is 10.6 or later.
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

# renovate: datasource=github-releases depName=goreleaser/goreleaser extractVersion=^v(?<version>.*)$
GORELEASER_VERSION=2.20.7
GORELEASER_SHA256_LINUX_AMD64=64e922d54505a8ac65e01b8d494833092c28310c49f4601a41a9d5bc7cda8553
GORELEASER_SHA256_LINUX_ARM64=afd3adc9721a82a754d79bb0f5e9c985dd763e76b08fa055fcca4e3630585672

# renovate: datasource=github-releases depName=anchore/syft extractVersion=^v(?<version>.*)$
SYFT_VERSION=1.58.0
SYFT_SHA256_LINUX_AMD64=8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
SYFT_SHA256_LINUX_ARM64=3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2

# renovate: datasource=github-releases depName=sigstore/cosign extractVersion=^v(?<version>.*)$
COSIGN_VERSION=3.1.7
COSIGN_SHA256_LINUX_AMD64=51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
COSIGN_SHA256_LINUX_ARM64=c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977

# renovate: datasource=github-releases depName=aquasecurity/trivy extractVersion=^v(?<version>.*)$
TRIVY_VERSION=0.77.0
TRIVY_SHA256_LINUX_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
TRIVY_SHA256_LINUX_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595

# renovate: datasource=github-releases depName=gitleaks/gitleaks extractVersion=^v(?<version>.*)$
GITLEAKS_VERSION=8.30.1
GITLEAKS_SHA256_LINUX_AMD64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
GITLEAKS_SHA256_LINUX_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080

# ssh-keygen of OpenSSH 10.6p2, for the tests only: the first release with ssh-mldsa44-ed25519 keys,
# from Debian's openssh-common 1:10.6p2-1~bpo13+1. snapshot.debian.org keeps every file Debian
# published, by its SHA-1; the SHA-256 is what is checked.
OPENSSH_PQ_FILE_AMD64=c763abe0dfcbeb46256226ecf29b4db0c16e7539
OPENSSH_PQ_FILE_ARM64=aa008497d96bc42c2593ef09798f3827a7355f43
OPENSSH_PQ_SHA256_LINUX_AMD64=d4ce4e43779ff91f88b1af7f49e94275b0180cbdeef384a03fb5ceadd3d0c682
OPENSSH_PQ_SHA256_LINUX_ARM64=b6f5db70d2a43c517577a07c539e8f7c1465fc79dd8380b5c4694a8b3373545f

die() { echo "install-tools: $*" >&2; exit 1; }

prefix=""
link_go=false
sops_only=false
user_tools=false
release_tools=false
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
	--user-tools)
		user_tools=true
		shift
		;;
	--release-tools)
		release_tools=true
		shift
		;;
	*) die "unknown argument: $1" ;;
	esac
done
! { $sops_only && $link_go; } || die "--link-go is for a development machine, not with --sops-only"
! { $release_tools && { $sops_only || $link_go || $user_tools; }; } || die "--release-tools installs only the release tools; run it on its own"
! { $user_tools && { $sops_only || $link_go; }; } || die "--user-tools installs sops and age only; give no other choice with it"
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

# release_tool NAME VERSION URL SHA256 MEMBER: install one release tool from a .tar.gz (MEMBER
# is the binary's path inside it) or, with MEMBER "-", a bare binary; kept when already at VERSION.
release_tool() {
	local name=$1 version=$2 url=$3 sum=$4 member=$5
	if [ -f "$prefix/.$name.version" ] && [ "$(cat "$prefix/.$name.version")" = "$version" ] && [ -x "$prefix/$name" ]; then
		echo "$name $version already installed"
		return
	fi
	if [ "$member" = - ]; then
		fetch "$url" "$work/$name" "$sum"
	else
		fetch "$url" "$work/$name.tar.gz" "$sum"
		tar -xzf "$work/$name.tar.gz" -C "$work" "$member"
		[ "$member" = "$name" ] || mv "$work/$member" "$work/$name"
	fi
	install -m 0755 "$work/$name" "$prefix/$name"
	echo "$version" >"$prefix/.$name.version"
	echo "installed $name $version"
}

if $release_tools; then
	gh=https://github.com
	case "$arch" in
	amd64) gr_arch=x86_64 tv_arch=64bit gl_arch=x64 ;;
	arm64) gr_arch=arm64 tv_arch=ARM64 gl_arch=arm64 ;;
	esac
	sum() { local v="${1}_SHA256_LINUX_${arch^^}"; echo "${!v}"; }
	release_tool goreleaser "$GORELEASER_VERSION" \
		"$gh/goreleaser/goreleaser/releases/download/v$GORELEASER_VERSION/goreleaser_Linux_$gr_arch.tar.gz" "$(sum GORELEASER)" goreleaser
	release_tool syft "$SYFT_VERSION" \
		"$gh/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_$arch.tar.gz" "$(sum SYFT)" syft
	release_tool cosign "$COSIGN_VERSION" \
		"$gh/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign-linux-$arch" "$(sum COSIGN)" -
	release_tool trivy "$TRIVY_VERSION" \
		"$gh/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_Linux-$tv_arch.tar.gz" "$(sum TRIVY)" trivy
	release_tool gitleaks "$GITLEAKS_VERSION" \
		"$gh/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_linux_$gl_arch.tar.gz" "$(sum GITLEAKS)" gitleaks
	case ":$PATH:" in
	*":$prefix:"*) ;;
	*) echo "note: $prefix is not on PATH; add it before running the release tools" ;;
	esac
	exit 0
fi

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
	*) echo "note: $prefix is not on PATH; mintmark render runs sops by name, so if render runs on this host, add it to PATH (for Komodo, the Periphery container's PATH, as docs/install/deploy-host.md shows)" ;;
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

if $user_tools; then
	case ":$PATH:" in
	*":$prefix:"*) ;;
	*) echo "note: $prefix is not on PATH; add it, since mintmark runs sops by name" ;;
	esac
	exit 0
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

# ssh-keygen-pq: for the tests of post-quantum signing keys, unless the system's own will do.
makes_pq() { rm -f "$work/pq" "$work/pq.pub"; "$1" -q -t mldsa44-ed25519 -N "" -f "$work/pq" >/dev/null 2>&1; }
if makes_pq ssh-keygen; then
	echo "ssh-keygen makes post-quantum keys: ssh-keygen-pq is not needed"
elif makes_pq "$prefix/ssh-keygen-pq"; then
	echo "ssh-keygen-pq already installed"
else
	case "$arch" in
	amd64) pq_file=$OPENSSH_PQ_FILE_AMD64 pq_sha256=$OPENSSH_PQ_SHA256_LINUX_AMD64 ;;
	arm64) pq_file=$OPENSSH_PQ_FILE_ARM64 pq_sha256=$OPENSSH_PQ_SHA256_LINUX_ARM64 ;;
	esac
	fetch "https://snapshot.debian.org/file/$pq_file" "$work/openssh.deb" "$pq_sha256"
	if command -v dpkg-deb >/dev/null; then
		dpkg-deb --fsys-tarfile "$work/openssh.deb" >"$work/openssh.tar"
	elif command -v ar >/dev/null && command -v xz >/dev/null; then
		ar p "$work/openssh.deb" data.tar.xz | xz -dc >"$work/openssh.tar"
	else
		die "dpkg-deb, or ar and xz, are required to unpack ssh-keygen-pq"
	fi
	tar -xf "$work/openssh.tar" -C "$work" ./usr/bin/ssh-keygen
	makes_pq "$work/usr/bin/ssh-keygen" || die "the ssh-keygen of OpenSSH 10.6 does not run here: it needs OpenSSL 3 and a glibc as new as Debian 13's"
	install -m 0755 "$work/usr/bin/ssh-keygen" "$prefix/ssh-keygen-pq"
	echo "installed ssh-keygen-pq (OpenSSH 10.6p2)"
fi

case ":$PATH:" in
*":$prefix:"*) ;;
*) echo "note: $prefix is not on PATH; add it before running the tests" ;;
esac
