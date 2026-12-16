#!/usr/bin/env bash
# Pins the SHA-256 sums in scripts/install-tools.sh for the tool versions it names. Run it after
# a version changes there, for example on a Renovate pull request, then review the diff and commit.
#
#   scripts/update-tool-sums.sh [TOOL ...]     TOOL: sops goreleaser syft cosign trivy gitleaks
#                                              (default: all of them)
#
# For each supported platform it takes the sum from the release's own checksums file, downloads
# the binary, and checks the two agree before writing anything. It changes only that tool's
# <TOOL>_SHA256_* lines, and only when every platform checks out. For Trivy it first checks the
# checksums file's keyless signature against Trivy's own release workflow with cosign (installed
# by install-tools.sh --release-tools), because a Trivy release was forged in March 2026.
#
# The sums still come from each project's GitHub release. What this adds over trusting them
# at install time is a person: the new sums appear in a diff that someone reviews and commits.
set -euo pipefail

die() { echo "update-tool-sums: $*" >&2; exit 1; }

script=$(dirname "$0")/install-tools.sh
[ -f "$script" ] || die "cannot find $script"
for cmd in curl sha256sum awk; do
	command -v "$cmd" >/dev/null || die "$cmd is required"
done

gh=https://github.com
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# pin TOOL VAR CHECKSUMS_URL AMD64_ASSET ARM64_ASSET BASE_URL
pin() {
	local tool=$1 var=$2 sums_url=$3 base=$6
	local -A asset=([amd64]=$4 [arm64]=$5) got=()
	curl -fsSL --retry 3 -o "$work/$tool.sums" "$sums_url" || die "could not download the checksums file for $tool"
	if [ "$tool" = trivy ]; then
		command -v cosign >/dev/null || die "cosign is needed to check Trivy's signature: scripts/install-tools.sh --release-tools"
		curl -fsSL --retry 3 -o "$work/$tool.bundle" "$sums_url.sigstore.json" || die "could not download Trivy's signature bundle"
		cosign verify-blob "$work/$tool.sums" --bundle "$work/$tool.bundle" \
			--certificate-oidc-issuer https://token.actions.githubusercontent.com \
			--certificate-identity "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v$version" ||
			die "Trivy's checksums file is not signed by its release workflow for v$version"
	fi
	for arch in amd64 arm64; do
		local file=${asset[$arch]}
		local s
		s=$(awk -v f="$file" '$2 == f { print $1 }' "$work/$tool.sums")
		[[ "$s" =~ ^[0-9a-f]{64}$ ]] || die "no SHA-256 for $file in $tool's checksums file"
		curl -fsSL --retry 3 -o "$work/$file" "$base/$file" || die "could not download $file"
		echo "$s  $work/$file" | sha256sum -c --quiet - || die "$file does not match its published sum"
		got[$arch]=$s
		echo "$tool $version linux/$arch: $s"
	done
	sed -i -e "s/^${var}_SHA256_LINUX_AMD64=.*/${var}_SHA256_LINUX_AMD64=${got[amd64]}/" \
		-e "s/^${var}_SHA256_LINUX_ARM64=.*/${var}_SHA256_LINUX_ARM64=${got[arm64]}/" "$script"
}

tools=("$@")
[ ${#tools[@]} -gt 0 ] || tools=(sops goreleaser syft cosign trivy gitleaks)
for tool in "${tools[@]}"; do
	var=${tool^^}
	version=$(sed -n "s/^${var}_VERSION=//p" "$script")
	[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "${var}_VERSION in $script is not a version: '$version'"
	case $tool in
	sops) b=$gh/getsops/sops/releases/download/v$version
		pin sops SOPS "$b/sops-v$version.checksums.txt" "sops-v$version.linux.amd64" "sops-v$version.linux.arm64" "$b" ;;
	goreleaser) b=$gh/goreleaser/goreleaser/releases/download/v$version
		pin goreleaser GORELEASER "$b/checksums.txt" goreleaser_Linux_x86_64.tar.gz goreleaser_Linux_arm64.tar.gz "$b" ;;
	syft) b=$gh/anchore/syft/releases/download/v$version
		pin syft SYFT "$b/syft_${version}_checksums.txt" "syft_${version}_linux_amd64.tar.gz" "syft_${version}_linux_arm64.tar.gz" "$b" ;;
	cosign) b=$gh/sigstore/cosign/releases/download/v$version
		pin cosign COSIGN "$b/cosign_checksums.txt" cosign-linux-amd64 cosign-linux-arm64 "$b" ;;
	trivy) b=$gh/aquasecurity/trivy/releases/download/v$version
		pin trivy TRIVY "$b/trivy_${version}_checksums.txt" "trivy_${version}_Linux-64bit.tar.gz" "trivy_${version}_Linux-ARM64.tar.gz" "$b" ;;
	gitleaks) b=$gh/gitleaks/gitleaks/releases/download/v$version
		pin gitleaks GITLEAKS "$b/gitleaks_${version}_checksums.txt" "gitleaks_${version}_linux_x64.tar.gz" "gitleaks_${version}_linux_arm64.tar.gz" "$b" ;;
	*) die "unknown tool: $tool" ;;
	esac
done
echo "updated $script; review the diff before committing"
