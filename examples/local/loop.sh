#!/usr/bin/env bash
# The local test kit's whole loop, as an agent and a deploy host would run it: pin the minter's
# key on the host, mint, verify, render, and start a demo service with the rendered .env.
#
#   <kit>/loop.sh            (setup.sh --loop runs it once the kit is made)
#
# Host app-host-01's side lives in <kit>/hosts/app-host-01/: its pinned allowed_signers and
# operator_signers (in place of /etc/mintmark/), its ledger.json (in place of
# /var/lib/mintmark/), and deploy/myapp/.env, the rendered file. Its age key is
# <kit>/keys/app-host-01.age. The demo service (loop-compose.yaml, busybox pinned by digest)
# prints each expected variable's NAME and "present", never a value. Without Docker the loop
# stops after render and says so.
#
# Run it again and it mints nothing new (the secrets exist), and renders again: the ledger
# then shows them unchanged. Every key and value is throwaway. Contract:
# docs/reference/test-kit.md.
set -euo pipefail

kit=$(cd -- "$(dirname -- "$0")" && pwd)
repo=$kit/repo
host=app-host-01
etc=$kit/hosts/$host
deploy=$etc/deploy/myapp
url=http://127.0.0.1:8787
names=(MYAPP_JWT_SECRET MYAPP_DATA_KEY)

step() { printf '== %s\n' "$*"; }
fail() {
	echo "loop.sh: $*" >&2
	exit 1
}
[ -f "$kit/.mintmark-local-kit" ] || fail "$kit is not a test kit (run setup.sh first)"
command -v mintmark >/dev/null || fail "mintmark is not on PATH"
if grep -q '^tls:' "$kit/minter/mintmark.yaml"; then
	url=https://127.0.0.1:8787
	export MINTMARK_CA_FILE=$kit/minter/tls/ca.crt
fi

step "minter"
started=0
if ! "$kit/minter.sh" status >/dev/null 2>&1; then
	"$kit/minter.sh" start >/dev/null || fail "minter: could not start it (see $kit/minter.sh logs)"
	started=1
fi
stop_minter() { [ "$started" = 0 ] || "$kit/minter.sh" stop >/dev/null 2>&1 || true; }
trap stop_minter EXIT

step "trust add: pin the minter's key on $host"
fp=$(mintmark signing-key show --config "$kit/minter/mintmark.yaml" --data-dir "$kit/minter/data" |
	sed -n 's/^fingerprint: //p')
[ -n "$fp" ] || fail "trust add: signing-key show gave no fingerprint"
mintmark trust add --server "$url" --out "$etc/allowed_signers" --fingerprint "$fp" >/dev/null ||
	fail "trust add: refused (see above)"

step "mint: two secrets for myapp on $host, one rotation: forbidden"
if [ -e "$repo/hosts/$host/secrets/myapp/MYAPP_DATA_KEY.env.sops" ]; then
	echo "already minted: nothing to do"
else
	MINTMARK_TOKEN=$(cat "$kit/minter/token") mintmark mint --server "$url" --repo "$repo" \
		--host "$host" --service myapp \
		--secret MYAPP_JWT_SECRET:base64 --secret MYAPP_DATA_KEY:hex \
		--rotation MYAPP_JWT_SECRET=allowed --rotation MYAPP_DATA_KEY=forbidden >/dev/null ||
		fail "mint: refused (see above)"
	git -C "$repo" add -A
	git -C "$repo" commit -q -m "Mint myapp's secrets for $host"
fi

step "verify"
mintmark verify --repo "$repo" >/dev/null || fail "verify: failed (run mintmark verify --repo $repo)"

step "render: $host deploys myapp"
init=()
[ -e "$etc/ledger.json" ] || init=(--init-ledger)
mkdir -p -m 0700 "$deploy"
SOPS_AGE_KEY_FILE=$kit/keys/$host.age mintmark render --repo "$repo" --dir "$repo/hosts/$host" \
	--service myapp --out "$deploy/.env" \
	--allowed-signers "$etc/allowed_signers" --operator-signers "$etc/operator_signers" \
	--ledger "$etc/ledger.json" ${init[@]+"${init[@]}"} >/dev/null ||
	fail "render: refused (see above)"
for n in "${names[@]}"; do
	grep -q "^$n=" "$deploy/.env" || fail "render: $n is not in $deploy/.env"
done
echo "wrote $deploy/.env (mode $(stat -c %a "$deploy/.env" 2>/dev/null || stat -f %Lp "$deploy/.env"))"

step "compose up"
if ! command -v docker >/dev/null; then
	echo "compose up skipped: docker not found"
	exit 0
fi
if ! docker info >/dev/null 2>&1; then
	echo "compose up skipped: docker is installed but not running (or not usable by this user)"
	exit 0
fi
# Compose's own progress goes to a file, shown only if the service fails.
log=$kit/loop-compose.log
ENV_FILE=$deploy/.env docker compose -f "$kit/loop-compose.yaml" -p "mintmark-kit-loop" up \
	--abort-on-container-exit --exit-code-from demo --quiet-pull --no-color 2>"$log" |
	sed -n 's/^[^|]*| //p' || { cat "$log" >&2; fail "compose up: the demo service failed (see above)"; }
docker compose -f "$kit/loop-compose.yaml" -p "mintmark-kit-loop" down --volumes >/dev/null 2>&1 || true
echo "Done: minted, verified, rendered and deployed."
