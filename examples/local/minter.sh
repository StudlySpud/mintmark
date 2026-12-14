#!/usr/bin/env bash
# The local test kit's minter as a local process: start | stop | status | logs.
#
#   <kit>/minter.sh start    runs mintmark serve in the background on 127.0.0.1:8787 and waits
#                            (at most 5 s) until GET /v1/signing-key answers
#   <kit>/minter.sh stop     sends SIGTERM and waits for it to finish in-flight requests
#   <kit>/minter.sh status   running or not, and ready or not, from its log
#   <kit>/minter.sh logs     its log (JSON lines)
#
# Needs mintmark and curl on PATH. setup.sh copies this script into the kit; it finds the kit's
# files next to itself. Contract: docs/reference/test-kit.md.
set -euo pipefail

kit=$(cd -- "$(dirname -- "$0")" && pwd)
m=$kit/minter
pidfile=$m/serve.pid
logfile=$m/serve.log
url=http://127.0.0.1:8787

die() {
	echo "minter.sh: $*" >&2
	exit 1
}
# Running: the saved pid is alive and is this kit's minter. After a reboot the pid may belong
# to some other process, which must never be signalled.
running() {
	[ -f "$pidfile" ] || return 1
	case "$(ps -p "$(cat "$pidfile")" -o args= 2>/dev/null)" in
	*"mintmark serve --config $m/mintmark.yaml"*) return 0 ;;
	*) return 1 ;;
	esac
}

case "${1:-}" in
start)
	if running; then
		echo "the minter is already running (pid $(cat "$pidfile"))"
		exit 0
	fi
	command -v mintmark >/dev/null || die "mintmark is not on PATH"
	command -v curl >/dev/null || die "curl is not on PATH"
	# Another minter (an older kit's, or one a test left behind) would answer for this one.
	if curl -sS -o /dev/null "$url/v1/signing-key" 2>/dev/null; then
		die "something is already listening on 127.0.0.1:8787; stop it first"
	fi
	mintmark serve --config "$m/mintmark.yaml" --policy "$kit/repo/.mintmark/policy.yaml" \
		--sops-config "$kit/repo/.sops.yaml" --data-dir "$m/data" >>"$logfile" 2>&1 &
	echo $! >"$pidfile"
	for _ in $(seq 50); do
		if curl -fsS -o /dev/null "$url/v1/signing-key" 2>/dev/null; then
			"$0" status
			exit 0
		fi
		running || break
		sleep 0.1
	done
	tail -n 20 "$logfile" >&2 || true
	running && kill "$(cat "$pidfile")" 2>/dev/null || true
	rm -f "$pidfile"
	die "the minter did not answer on $url within 5 s; its log is above"
	;;
stop)
	if ! running; then
		rm -f "$pidfile"
		echo "the minter is not running"
		exit 0
	fi
	pid=$(cat "$pidfile")
	kill "$pid"
	for _ in $(seq 150); do
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	kill -0 "$pid" 2>/dev/null && die "pid $pid did not stop within 15 s"
	rm -f "$pidfile"
	echo "the minter stopped"
	;;
status)
	if ! running; then
		echo "the minter is not running"
		exit 3
	fi
	last=$(grep -E '"event":"(ready|not_ready)"' "$logfile" | tail -n 1 || true)
	case "$last" in
	*'"event":"ready"'*) echo "the minter is running (pid $(cat "$pidfile")) on $url and ready" ;;
	*) echo "the minter is running (pid $(cat "$pidfile")) on $url but NOT ready; see: $0 logs" ;;
	esac
	;;
logs)
	[ -f "$logfile" ] || die "no log yet: start the minter first"
	cat "$logfile"
	;;
*)
	echo "usage: $0 start|stop|status|logs" >&2
	exit 2
	;;
esac
