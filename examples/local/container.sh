#!/usr/bin/env bash
# The local test kit's minter in a container: up | down | reset | status | logs.
#
#   <kit>/container.sh up      builds the image, trusts the kit's operator key and issues the
#                              container's token (minter/container-token) on first run, starts
#                              it on 127.0.0.1:8788, and pins its signing key in the kit
#                              repository's allowed_signers as mint-02, committing that change
#   <kit>/container.sh down    stops it; its data volume is kept
#   <kit>/container.sh reset   stops it and deletes its data volume and token
#   <kit>/container.sh status  docker compose ps
#   <kit>/container.sh logs    its log (JSON lines)
#
# These are the container steps of the operator guide's "First setup" (trust the operator key,
# issue a token, pin the minter's signing key), run against the kit. Needs Docker with compose,
# and curl. Contract: docs/reference/test-kit.md.
set -euo pipefail

kit=$(cd -- "$(dirname -- "$0")" && pwd)
cd "$kit"
url=http://127.0.0.1:8788
token=minter/container-token

die() {
	echo "container.sh: $*" >&2
	exit 1
}
dc() { docker compose --project-directory "$kit" -f "$kit/compose.yaml" "$@"; }

case "${1:-}" in
up)
	command -v docker >/dev/null || die "docker is not on PATH"
	command -v curl >/dev/null || die "curl is not on PATH"
	dc build -q
	if [ ! -s "$token" ]; then
		echo "== trusting the operator key in the container's data volume"
		dc run --rm -T mintmark operator-key add --data-dir /data "$(cat keys/operator.pub)"
		echo "== issuing the container's token (agent-container, all three hosts)"
		if ! notes=$( (umask 077 && dc run --rm -T mintmark token create --name agent-container \
			--hosts app-host-01,app-host-02,lab-host --policy /repo/.mintmark/policy.yaml >"$token.new") 2>&1); then
			rm -f "$token.new"
			die "token create failed: $notes"
		fi
		mv "$token.new" "$token"
	fi
	# Another kit's container (or anything else) on the port would answer for this one.
	if [ -z "$(dc ps -q mintmark 2>/dev/null)" ] && curl -sS -o /dev/null "$url/v1/signing-key" 2>/dev/null; then
		die "something is already listening on 127.0.0.1:8788; stop it first"
	fi
	dc up -d
	for _ in $(seq 100); do
		curl -fsS -o /dev/null "$url/v1/signing-key" 2>/dev/null && break
		sleep 0.2
	done
	curl -fsS -o /dev/null "$url/v1/signing-key" || { dc logs mintmark >&2; die "the container did not answer on $url within 20 s; its log is above"; }
	line=$(dc exec -T mintmark mintmark signing-key show | sed -n 's/^allowed_signers: //p')
	[ -n "$line" ] || die "signing-key show gave no allowed_signers line"
	if ! grep -qxF -- "$line" repo/.mintmark/allowed_signers; then
		# A trust-file change belongs on main, not in a branch of mints (CI flags it there, F59).
		branch=$(git -C repo symbolic-ref --quiet --short HEAD || true)
		[ "$branch" = main ] || die "the container is running, but its signing key is not pinned: the pin is committed on main, and repo is on '${branch:-a detached HEAD}'. Check out main and run: $0 up"
		echo "== pinning the container's signing key (mint-02) in repo/.mintmark/allowed_signers"
		echo "$line" >>repo/.mintmark/allowed_signers
		git -C repo add .mintmark/allowed_signers
		git -C repo commit -q -m "Trust the container minter's signing key (mint-02)" -- .mintmark/allowed_signers
	fi
	if dc logs mintmark | grep -q '"event":"ready"'; then
		echo "the container is running on $url and ready; its token is in $kit/$token"
	else
		echo "the container is running on $url but NOT ready; see: $0 logs"
	fi
	;;
down) dc down ;;
reset)
	dc down --volumes
	rm -f "$token"
	;;
status) dc ps ;;
logs) dc logs --no-log-prefix mintmark ;;
*)
	echo "usage: $0 up|down|reset|status|logs" >&2
	exit 2
	;;
esac
