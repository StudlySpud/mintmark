#!/usr/bin/env bash
# The local test kit's minter as a local process: start | stop | status | logs | reload | renew.
#
#   <kit>/minter.sh start    runs mintmark serve in the background on 127.0.0.1:8787 and waits
#                            (at most 5 s) until GET /healthz answers, then reports /readyz
#   <kit>/minter.sh stop     sends SIGTERM and waits for it to finish in-flight requests
#   <kit>/minter.sh status   running or not, and ready or not, from GET /readyz
#   <kit>/minter.sh logs     its log (JSON lines)
#   <kit>/minter.sh reload   sends SIGHUP: the minter checks its files now, not in up to 30 s
#   <kit>/minter.sh renew    a kit made with setup.sh --tls only: writes a new certificate and
#                            key for the minter over the old files, from the kit's CA
#
# Needs mintmark and curl on PATH, and openssl for renew. setup.sh copies this script into the kit; it finds the kit's
# files next to itself. Contract: docs/reference/test-kit.md.
set -euo pipefail

kit=$(cd -- "$(dirname -- "$0")" && pwd)
m=$kit/minter
pidfile=$m/serve.pid
logfile=$m/serve.log
tlsdir=$m/tls
url=http://127.0.0.1:8787
tlsopt=()
if grep -q '^tls:' "$m/mintmark.yaml" 2>/dev/null; then
	url=https://127.0.0.1:8787
	tlsopt=(--cacert "$tlsdir/ca.crt")
fi
# get: curl with the kit's CA when the minter serves TLS.
get() { curl ${tlsopt[@]+"${tlsopt[@]}"} "$@"; }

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
	if (exec 3<>/dev/tcp/127.0.0.1/8787) 2>/dev/null; then
		die "something is already listening on 127.0.0.1:8787; stop it first"
	fi
	mintmark serve --config "$m/mintmark.yaml" --policy "$kit/repo/.mintmark/policy.yaml" \
		--sops-config "$kit/repo/.sops.yaml" --data-dir "$m/data" >>"$logfile" 2>&1 &
	echo $! >"$pidfile"
	for _ in $(seq 50); do
		if get -fsS -o /dev/null "$url/healthz" 2>/dev/null; then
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
	code=$(get -sS -o /dev/null -w '%{http_code}' "$url/readyz" 2>/dev/null || true)
	case "$code" in
	200) echo "the minter is running (pid $(cat "$pidfile")) on $url and ready" ;;
	503) echo "the minter is running (pid $(cat "$pidfile")) on $url but NOT ready; see: $0 logs" ;;
	*) echo "the minter is running (pid $(cat "$pidfile")) but does not answer on $url; see: $0 logs" ;;
	esac
	;;
reload)
	running || die "the minter is not running"
	kill -HUP "$(cat "$pidfile")"
	echo "the minter is checking its files now; see: $0 logs"
	;;
renew)
	[ -f "$tlsdir/ca.key" ] || die "this kit does not serve TLS: make one with setup.sh --tls"
	command -v openssl >/dev/null || die "openssl is not on PATH"
	printf '[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = localhost\n' >"$tlsdir/server.cnf"
	printf 'subjectAltName = DNS:localhost,IP:127.0.0.1\nextendedKeyUsage = serverAuth\nkeyUsage = critical,digitalSignature\n' >"$tlsdir/server.ext"
	(
		umask 077
		openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tlsdir/server.key.new" 2>/dev/null &&
			openssl req -new -key "$tlsdir/server.key.new" -config "$tlsdir/server.cnf" -out "$tlsdir/server.csr" 2>/dev/null &&
			openssl x509 -req -in "$tlsdir/server.csr" -CA "$tlsdir/ca.crt" -CAkey "$tlsdir/ca.key" \
				-set_serial "0x$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" -days 90 \
				-extfile "$tlsdir/server.ext" -out "$tlsdir/server.crt.new" 2>/dev/null
	) || die "openssl could not make the certificate"
	chmod 0644 "$tlsdir/server.crt.new"
	# Both files are written first, then renamed over the old ones, as renewal tools do.
	mv "$tlsdir/server.crt.new" "$tlsdir/server.crt"
	mv "$tlsdir/server.key.new" "$tlsdir/server.key"
	rm -f "$tlsdir/server.csr"
	echo "renewed $tlsdir/server.crt: a running minter serves it from its next check (within 30 s), or at once after: $0 reload"
	;;
logs)
	[ -f "$logfile" ] || die "no log yet: start the minter first"
	cat "$logfile"
	;;
*)
	echo "usage: $0 start|stop|status|logs|reload|renew" >&2
	exit 2
	;;
esac
