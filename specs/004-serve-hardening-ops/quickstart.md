# Quickstart: hardening and operations against the local test kit

A hand walk-through of milestone 5 against the built binary (AGENTS.md step 4). Contracts:
[mint-api-changes.md](contracts/mint-api-changes.md),
[mintmark-config-changes.md](contracts/mintmark-config-changes.md),
[health-and-status.md](contracts/health-and-status.md), [audit-log.md](contracts/audit-log.md),
[test-kit-changes.md](contracts/test-kit-changes.md).

## Prerequisites

As milestone 4's quickstart, plus `openssl` for part 1 and Docker for part 7.

```bash
go build -o "$HOME/bin/mintmark" ./cmd/mintmark
examples/local/setup.sh --fresh --tls /tmp/kit && cd /tmp/kit && . ./env.sh
./minter.sh start
```

Expected: the log has `tls_loaded` (subject, fingerprint, expiry) and `ready`.

## 1. Native TLS and renewal without a restart

```bash
curl -s --cacert minter/tls/ca.crt https://127.0.0.1:8787/readyz | jq .tls
curl -s http://127.0.0.1:8787/healthz; echo "exit $?"      # plain HTTP to a TLS listener
./minter.sh renew && sleep 31
curl -s --cacert minter/tls/ca.crt https://127.0.0.1:8787/readyz | jq .tls.sha256
echo broken > minter/tls/server.key && chmod 600 minter/tls/server.key && ./minter.sh reload
curl -s --cacert minter/tls/ca.crt https://127.0.0.1:8787/healthz
```

Expected: the plain request gets Go's fixed `400` answer ("Client sent an HTTP request to an
HTTPS server"), served by no handler of Mintmark's, so curl itself exits 0; after `renew`, a new fingerprint with no restart and a
`tls_reloaded` line; after the broken key, `tls_reload_refused` and the minter still serving the
previous pair. Restore with `./minter.sh renew`.

## 2. Health and `mintmark healthcheck`

```bash
mintmark healthcheck --config minter/mintmark.yaml; echo "exit $?"
mv minter/data/operator_signers /tmp/os && ./minter.sh stop && ./minter.sh start
mintmark healthcheck --config minter/mintmark.yaml; echo "exit $?"
curl -s --cacert minter/tls/ca.crt https://127.0.0.1:8787/readyz | jq '.checks, .ready'
```

Expected: `ready`, exit 0; then `not ready: operator_keys, policy, recipients (…)`, exit 1, `/readyz` `503` with
those checks `failing`. Then part 3 makes it ready without a restart.

## 3. Reload trust and config without a restart

```bash
mintmark operator-key add --data-dir minter/data --name kit "$(cat keys/operator.pub)"
sleep 31; curl -s --cacert minter/tls/ca.crt https://127.0.0.1:8787/readyz | jq .ready
```

Expected: `true`; the log has `config_reload` (applied) and the echoed `operator_key_added`
(`source: seen_by_minter`); `minter/data/audit.jsonl` has the command's own event.

Then, in `repo/`: edit the policy without signing it, and `./minter.sh reload`. Expected:
`policy_rejected` naming the bad signature, and mints still work. Sign it with `mintmark sign`
and reload: `config_reload` with the next serial. Set `limits.per_token_per_minute: 2` in
`minter/mintmark.yaml` and reload: applied. Change `name:` and reload: `needs_restart`, nothing
changed.

## 4. Rate limits and the attempts record

```bash
for i in 1 2 3; do curl -s -o /dev/null -w '%{http_code} ' --cacert minter/tls/ca.crt \
  -H "Authorization: Bearer $(cat minter/token)" https://127.0.0.1:8787/v1/types; done; echo
for i in $(seq 1 200); do curl -s -o /dev/null --cacert minter/tls/ca.crt \
  -H "Authorization: Bearer mmk_tok_AAAAAAAAAAAAAAAAAAAAAA_$(printf 'A%.0s' $(seq 43))" \
  https://127.0.0.1:8787/v1/mint -X POST; done
wc -l minter/data/attempts.jsonl minter/data/audit.jsonl; sleep 60; tail -1 minter/data/attempts.jsonl
```

Expected: `200 200 429`; the 200 junk requests add about 10 `attempt` lines and then one
`attempts_summary` with the rest counted; `audit.jsonl` gains nothing from them.

## 5. Discovery

```bash
T="Authorization: Bearer $(cat minter/token)"
curl -s --cacert minter/tls/ca.crt -H "$T" https://127.0.0.1:8787/v1/hosts | jq .
curl -s --cacert minter/tls/ca.crt https://127.0.0.1:8787/v1/openapi.json | jq '.paths | keys'
```

Expected: the token's three hosts with path templates and the loaded hashes; the seven routes.

## 6. `minter-status` after a re-key

Change `app-host-02`'s key in `repo/.sops.yaml` as the "Re-keying a host" runbook says, then
`mintmark rekey --server https://127.0.0.1:8787` with `SSL_CERT_FILE=minter/tls/ca.crt`.
Expected: the reminder says the minter is out of date. After `./minter.sh reload`,
`mintmark minter-status --server https://127.0.0.1:8787` says up to date, exit 0.

## 7. The container's health

```bash
./container.sh up && sleep 70 && ./container.sh status
```

Expected: the minter's status column shows `(healthy)`.

## 8. Trusted proxies

Set `trusted_proxies: ["0.0.0.0/0"]` and start: the minter exits naming the line. Set
`["127.0.0.1/32"]`, reload, and send a junk token with `X-Forwarded-For: 198.51.100.7`: the
attempt's `client` is `198.51.100.7`; with `X-Forwarded-For: nonsense`, `400`.
