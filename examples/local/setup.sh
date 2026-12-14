#!/usr/bin/env bash
# Mintmark's local test kit (milestone 3): throwaway keys, a signed policy and .sops.yaml, and a
# test repository with a sealed hand-written secret file per host, all in one directory.
#
#   examples/local/setup.sh [--fresh] <dir>
#
# Everything is made the way an operator would make it: keys with age-keygen and ssh-keygen,
# signatures with `mintmark sign` and `mintmark seal`. It writes nothing outside <dir>, and makes
# no minted file or receipt: those need the minter, which joins the kit in milestone 4.
# Every key it makes is throwaway: never use one for anything real.
# Contract: specs/002-operator-signed-policy/contracts/test-kit.md.
set -euo pipefail

usage() {
	echo "usage: $0 [--fresh] <dir>" >&2
	exit 2
}
die() {
	echo "setup.sh: $*" >&2
	exit 1
}

fresh=0
dir=
for arg in "$@"; do
	case "$arg" in
	--fresh) fresh=1 ;;
	-h | --help) usage ;;
	-*) echo "setup.sh: unknown option $arg" >&2; usage ;;
	*) [ -z "$dir" ] || usage; dir=$arg ;;
	esac
done
[ -n "$dir" ] || usage

marker=.mintmark-local-kit
hosts=(app-host-01 app-host-02 lab-host)

# Tools, before anything is written.
for tool in age-keygen ssh-keygen sops git mintmark; do
	command -v "$tool" >/dev/null || die "$tool is not on PATH (scripts/install-tools.sh installs the pinned versions)"
done
agever=$(age-keygen --version 2>/dev/null | sed 's/^v//')
case "$agever" in
1.[4-9]* | 1.[1-9][0-9]* | [2-9]*) ;;
*) die "age-keygen ${agever:-of unknown version} is too old: the kit needs 1.4.0 or later, which makes post-quantum keys" ;;
esac

# The directory: outside any Git checkout, and either new, empty, or an earlier kit.
parent=$(dirname -- "$dir")
[ -d "$parent" ] || die "$parent does not exist"
if git -C "$parent" rev-parse --git-dir >/dev/null 2>&1; then
	die "$dir is inside a Git checkout: give a directory outside any repository"
fi
if [ -e "$dir" ]; then
	[ -d "$dir" ] || die "$dir exists and is not a directory"
	if [ -e "$dir/$marker" ]; then
		[ "$fresh" = 1 ] || die "$dir already holds a test kit. Use it as it is, or give --fresh to delete it and start again"
		rm -rf -- "$dir"
	elif [ -n "$(ls -A -- "$dir")" ]; then
		die "$dir is not empty and is not a test kit: nothing was changed"
	fi
fi
mkdir -p -- "$dir"
dir=$(cd -- "$dir" && pwd)
echo "Mintmark local test kit (throwaway keys: never use them for anything real)" >"$dir/$marker"

keys=$dir/keys repo=$dir/repo
mkdir -m 0700 "$keys"
mkdir -p "$dir/data" "$repo/.mintmark"

echo "== keys"
recipient() { age-keygen -y "$keys/$1.age"; }
for k in "${hosts[@]}" operator master; do
	age-keygen -o "$keys/$k.age" 2>/dev/null
done
ssh-keygen -q -t ed25519 -N "" -C "mintmark-kit-operator" -f "$keys/operator"
ssh-keygen -q -t ed25519 -N "" -C "mintmark-kit-minter" -f "$keys/minter-signing"
op=$(recipient operator)
master=$(recipient master)

echo "== repository"
git init -q -b main "$repo"
git -C "$repo" config user.name "Mintmark test kit"
git -C "$repo" config user.email "kit@example.com"
{
	echo "creation_rules:"
	for h in "${hosts[@]}"; do
		echo "  - path_regex: '^hosts/$h/.*'"
		echo "    age: '$(recipient "$h"),$op,$master'"
	done
} >"$repo/.sops.yaml"
# mintmark sign adds serial and sops_config_sha256 (F86); repository names this repository.
cat >"$repo/.mintmark/policy.yaml" <<POLICY
repository: local/infra
output:
  path_template: "hosts/{host}/secrets/{service}/{name}.env.sops"
sops_config_file: /repo/.sops.yaml
operator_recipients:
  - $op
  - $master
hosts:
  app-host-01:
    recipients: sops_config
  app-host-02:
    recipients: sops_config
  lab-host:
    recipients:
      - $(recipient lab-host)
      - $op
      - $master
POLICY
printf '.env\n' >"$repo/.gitignore"
printf '%s\n' '*.env.sops -text' '.env.sops -text' '*.sops.yaml -text' '*.sops.json -text' \
	'*.mint -text' '*.seal -text' '*.accept -text' 'mintmark.index -text' >"$repo/.gitattributes"
echo "mint-01 namespaces=\"mintmark/v1\" $(cat "$keys/minter-signing.pub")" >"$repo/.mintmark/allowed_signers"

echo "== operator key trusted by the minter, each host and the repository"
opkey=$(cat "$keys/operator.pub")
mintmark operator-key add --data-dir "$dir/data" "$opkey"
mintmark trust add-operator --yes --out "$repo/.mintmark/operator_signers" "$opkey"
for h in "${hosts[@]}"; do
	mkdir -p "$dir/hosts/$h"
	mintmark trust add-operator --yes --out "$dir/hosts/$h/operator_signers" "$opkey" >/dev/null
done

echo "== policy and .sops.yaml signed"
mintmark sign --repo "$repo" --key "$keys/operator" --yes "$repo/.mintmark/policy.yaml" "$repo/.sops.yaml"

echo "== one hand-written secret file per host, sealed"
for h in "${hosts[@]}"; do
	mkdir -p "$repo/hosts/$h"
	printf 'SMTP_PASSWORD=fake-smtp-password-%s\n' "$h" |
		(cd "$repo" && sops --disable-version-check --config .sops.yaml encrypt \
			--input-type dotenv --output-type dotenv --filename-override "hosts/$h/.env.sops" /dev/stdin) \
			>"$repo/hosts/$h/.env.sops"
done
mintmark seal --repo "$repo" --key "$keys/operator" --yes --all

git -C "$repo" add -A
git -C "$repo" commit -q -m "Mintmark local test kit"

cat >"$dir/env.sh" <<ENV
# Source this to work in the kit as its operator: sops finds the operator's age key, and
# mintmark's operator commands sign with the kit's operator key.
export SOPS_AGE_KEY_FILE="$keys/operator.age"
export MINTMARK_OPERATOR_KEY="$keys/operator"
ENV

echo "== check"
mintmark policy check --repo "$repo" --data-dir "$dir/data"
mintmark verify --repo "$repo"
echo
echo "Done. To work in the kit: . $dir/env.sh && cd $repo"
