#!/usr/bin/env bash
# Pins the SHA-256 sums in scripts/install-tools.sh for the sops version it names. Run it after
# changing SOPS_VERSION, for example on a Renovate pull request, then review the diff and commit.
#
#   scripts/update-tool-sums.sh
#
# For each supported platform it takes the sum from the release's own checksums file, downloads
# the binary, and checks the two agree before writing anything. It changes only the
# SOPS_SHA256_* lines, and only when every platform checks out.
#
# The sums still come from the sops project's GitHub release. What this adds over trusting them
# at install time is a person: the new sums appear in a diff that someone reviews and commits.
set -euo pipefail

die() { echo "update-tool-sums: $*" >&2; exit 1; }

script=$(dirname "$0")/install-tools.sh
[ -f "$script" ] || die "cannot find $script"
for cmd in curl sha256sum awk; do
	command -v "$cmd" >/dev/null || die "$cmd is required"
done

version=$(sed -n 's/^SOPS_VERSION=//p' "$script")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "SOPS_VERSION in $script is not a version: '$version'"
base="https://github.com/getsops/sops/releases/download/v$version"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -fsSL --retry 3 -o "$work/checksums.txt" "$base/sops-v$version.checksums.txt" ||
	die "could not download the checksums file for sops $version"

declare -A sums
for arch in amd64 arm64; do
	file="sops-v$version.linux.$arch"
	sum=$(awk -v f="$file" '$2 == f { print $1 }' "$work/checksums.txt")
	[[ "$sum" =~ ^[0-9a-f]{64}$ ]] || die "no SHA-256 for $file in the checksums file"
	curl -fsSL --retry 3 -o "$work/$file" "$base/$file" || die "could not download $file"
	echo "$sum  $work/$file" | sha256sum -c --quiet - || die "$file does not match its published sum"
	sums[$arch]=$sum
	echo "sops $version linux/$arch: $sum"
done

sed -i \
	-e "s/^SOPS_SHA256_LINUX_AMD64=.*/SOPS_SHA256_LINUX_AMD64=${sums[amd64]}/" \
	-e "s/^SOPS_SHA256_LINUX_ARM64=.*/SOPS_SHA256_LINUX_ARM64=${sums[arm64]}/" \
	"$script"
echo "updated $script; review the diff before committing"
