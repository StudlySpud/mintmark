#!/usr/bin/env bash
# Mintmark's local test kit: throwaway keys, a signed policy and .sops.yaml, a test repository
# with a sealed hand-written secret file per host, and a minter to mint into it (milestone 4),
# all in one directory.
#
#   examples/local/setup.sh [--fresh] [--tls] [--loop] <dir>
#
# --loop then runs the kit's whole loop (loop.sh): pin the minter's key on a host, mint, verify,
# render, and compose up a demo service with the rendered .env (skipped without Docker).
#
# --tls also makes a throwaway certificate authority and a certificate for localhost and
# 127.0.0.1 with openssl, and has the local minter serve HTTPS with them (minter.sh renew
# writes a renewed certificate, to walk a renewal).
#
# Everything is made the way an operator would make it: keys with age-keygen and ssh-keygen,
# signatures with `mintmark sign` and `mintmark seal`, the minter's token with `mintmark token
# create`. It writes nothing outside <dir>, and makes no minted file or receipt: run the minter
# (minter.sh start, or container.sh up with Docker) and mint. Every key and token it makes is
# throwaway: never use one for anything real.
# Contract: docs/reference/test-kit.md.
set -euo pipefail

usage() {
	echo "usage: $0 [--fresh] [--tls] [--loop] <dir>" >&2
	exit 2
}
die() {
	echo "setup.sh: $*" >&2
	exit 1
}

fresh=0
tls=0
loop=0
dir=
for arg in "$@"; do
	case "$arg" in
	--fresh) fresh=1 ;;
	--tls) tls=1 ;;
	--loop) loop=1 ;;
	-h | --help) usage ;;
	-*) echo "setup.sh: unknown option $arg" >&2; usage ;;
	*) [ -z "$dir" ] || usage; dir=$arg ;;
	esac
done
[ -n "$dir" ] || usage

marker=.mintmark-local-kit
hosts=(app-host-01 app-host-02 lab-host)

# Tools, before anything is written.
for tool in age-keygen ssh-keygen sops git mintmark curl; do
	command -v "$tool" >/dev/null || die "$tool is not on PATH (scripts/install-tools.sh installs the pinned versions)"
done
if [ "$tls" = 1 ]; then
	command -v openssl >/dev/null || die "openssl is not on PATH: --tls makes the kit's certificate with it"
fi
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
		# The old kit's container keeps its data in a Docker volume outside the directory:
		# delete it too, or a new kit's container would start with the old one's keys.
		if [ -x "$dir/container.sh" ] && [ -f "$dir/compose.yaml" ] && command -v docker >/dev/null &&
			docker info >/dev/null 2>&1; then
			"$dir/container.sh" reset >/dev/null 2>&1 || echo "note: could not remove the old kit's container data; see: docker volume ls" >&2
		fi
		# minter.sh stops the old kit's minter only if its saved pid is still that minter.
		if [ -x "$dir/minter.sh" ]; then
			"$dir/minter.sh" stop >/dev/null 2>&1 || true
		fi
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
minter=$dir/minter
mkdir -p "$repo/.mintmark"
mkdir -m 0700 "$minter" "$minter/data"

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
# mintmark sign adds serial and sops_config_sha256; repository names this repository.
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
printf '.env\n*.mintmark-tmp-*\n' >"$repo/.gitignore"
printf '%s\n' '*.env.sops -text' '.env.sops -text' '*.sops.yaml -text' '*.sops.json -text' \
	'*.mint -text' '*.seal -text' '*.accept -text' '*.delete -text' 'mintmark.index -text' '*.sig -text' '.mintmark/** -text' >"$repo/.gitattributes"
echo "mint-01 namespaces=\"mintmark/v1\" $(cat "$keys/minter-signing.pub")" >"$repo/.mintmark/allowed_signers"

echo "== operator key trusted by the minter, each host and the repository"
opkey=$(cat "$keys/operator.pub")
mintmark operator-key add --data-dir "$minter/data" "$opkey"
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

echo "== the minter: configuration, and a token made the real way"
src=$(cd -- "$(dirname -- "$0")/../.." && pwd) # the Mintmark source, for the container's build
cat >"$minter/mintmark.yaml" <<CONFIG
# The kit's minter as a local process (minter.sh). Its signing key is the kit's, already in
# repo/.mintmark/allowed_signers as mint-01.
name: mint-01
repository: local/infra
listen: "127.0.0.1:8787"
signing_key_file: $keys/minter-signing
CONFIG
cat >"$minter/mintmark.compose.yaml" <<CONFIG
# The kit's minter in a container (container.sh, compose.yaml). It generates its own signing
# key in its data volume on first start, as a real deployment does; container.sh adds the key
# to repo/.mintmark/allowed_signers as mint-02.
name: mint-02
repository: local/infra
listen: ":8080"
CONFIG
if [ "$tls" = 1 ]; then
	# A throwaway certificate authority; minter.sh renew issues the minter's certificate from it.
	tlsdir=$minter/tls
	mkdir -m 0700 "$tlsdir"
	cat >"$tlsdir/ca.cnf" <<CNF
[req]
distinguished_name = dn
x509_extensions = ca_ext
prompt = no
[dn]
CN = Mintmark test kit CA (throwaway)
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
CNF
	(umask 077 && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tlsdir/ca.key" 2>/dev/null) ||
		die "openssl could not make the CA key"
	openssl req -x509 -new -key "$tlsdir/ca.key" -config "$tlsdir/ca.cnf" -days 365 -out "$tlsdir/ca.crt" 2>/dev/null ||
		die "openssl could not make the CA certificate"
	cat >>"$minter/mintmark.yaml" <<CONFIG
tls:
  cert_file: $tlsdir/server.crt
  key_file: $tlsdir/server.key
CONFIG
fi
# The token goes to minter/token (mode 0600) and nowhere else; what token create says about it
# (its id, name and hosts) is shown only if it fails.
if ! notes=$( (umask 077 && mintmark token create --name agent-local --hosts "$(IFS=,; echo "${hosts[*]}")" \
	--config "$minter/mintmark.yaml" --policy "$repo/.mintmark/policy.yaml" \
	--sops-config "$repo/.sops.yaml" --data-dir "$minter/data" >"$minter/token") 2>&1); then
	die "mintmark token create failed: $notes"
fi
echo "token agent-local (all three hosts) in $minter/token"

here=$(dirname -- "$0")
install -m 0755 "$here/minter.sh" "$dir/minter.sh"
install -m 0755 "$here/container.sh" "$dir/container.sh"
install -m 0755 "$here/loop.sh" "$dir/loop.sh"
install -m 0644 "$here/loop-compose.yaml" "$dir/loop-compose.yaml"
if [ "$tls" = 1 ]; then
	"$dir/minter.sh" renew >/dev/null || die "could not make the minter's certificate"
	echo "TLS: the local minter serves HTTPS with $minter/tls/server.crt"
fi
project=mintmark-kit-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
sed -e "s|@SRC@|$src|" -e "s|@NAME@|$project|" "$here/compose.yaml" >"$dir/compose.yaml"

echo "== check"
mintmark policy check --repo "$repo" --data-dir "$minter/data"
mintmark verify --repo "$repo"
echo
echo "Done. To work in the kit: . $dir/env.sh && cd $repo"
if [ "$tls" = 1 ]; then
	echo "To mint: $dir/minter.sh start, then mintmark mint --server https://127.0.0.1:8787 --ca-file $minter/tls/ca.crt, with MINTMARK_TOKEN from $minter/token (docs/getting-started.md)."
	echo "To check it: curl --cacert $minter/tls/ca.crt https://127.0.0.1:8787/readyz"
else
	echo "To mint: $dir/minter.sh start, then mintmark mint --server http://127.0.0.1:8787, with MINTMARK_TOKEN from $minter/token (docs/getting-started.md)."
fi
if [ "$loop" = 1 ]; then
	echo
	"$dir/loop.sh"
fi
