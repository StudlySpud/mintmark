# Research: hardening and operations for `mintmark serve`

Each decision names the requirement it serves. "Milestone 4" means what is on `main` after PR 29.

## R1. Native TLS: one package loads the pair, connections read it through a pointer

**Decision**: a new package `internal/tlskey` is the only code that loads the TLS pair
(`tls.LoadX509KeyPair`, nothing hand-parsed). It exposes a `Pair` holder: `Load(cert, key)`
checks the key file's mode with `os.Stat` first (group or other bits refuse it, before any read),
loads the pair, refuses a certificate whose `NotAfter` has passed, and returns the certificate's
public summary (subject, SHA-256 of the leaf's DER, `NotAfter`). The serving `tls.Config` uses
`GetCertificate`, which reads the current pair from an `atomic.Pointer`, so a reload changes the
pair for new handshakes only; connections in progress keep the one they started with. A failed
load leaves the pointer unchanged. `MinVersion` is Go's default (TLS 1.2); no cipher setting (FR-004).
Plain HTTP to the TLS listener fails the handshake and is answered by nothing of Mintmark's.

`internal/archtest` gains a rule: `crypto/tls.LoadX509KeyPair`, `crypto/tls.X509KeyPair`,
`crypto/x509.ParsePKCS1PrivateKey`, `ParsePKCS8PrivateKey`, `ParseECPrivateKey` and
`golang.org/x/crypto/ssh.ParseRawPrivateKey*` may appear only in `internal/tlskey` (the last
three nowhere at all, as today). The key is never logged; the summary carries only public facts.

**Change detection** for the pair is by `os.Stat` (device, inode, size, modification time in
nanoseconds) of both files, so no code outside `internal/tlskey` reads the key's bytes even to
hash them. Certificate renewal tools (certbot, acme.sh, lego) all replace or rewrite the files,
which changes at least the inode or the time.

**Expiry**: within 14 days, `tls_certificate_expiring` is logged at start, at each reload and once
a day, and appears in `/readyz`'s `warnings` (FR-003, User Story 4).

**Alternatives**: `certmagic` or `autocert` (ACME inside the minter) need outbound network,
which N7 forbids. Hashing the key file for change detection would put a key read outside the one
package. A separate TLS listener alongside plain HTTP: refused, so nothing is served without TLS by
mistake.

## R2. Rate limits with `golang.org/x/time/rate`

**Decision**: `golang.org/x/time/rate`, maintained by the Go team and already in the module graph
(indirect, v0.15.0), becomes a direct dependency; no new module enters the build. Each limit is a
token bucket refilled at `N per minute` with a burst of `N`:

- **per token**: one limiter per token id, created on first use;
- **global**: one limiter for all requests made with a valid token;
- **auth failures per client address**: a limiter per address that each failed authentication
  draws from. A request that presents a token from an address whose bucket is empty gets `429`
  **before** its token is checked (FR-005), so guessing is held to the limit.

`Retry-After` is the limiter's reservation delay rounded up to whole seconds (at least 1). A
failure is counted by reserving, not allowing, so failures from requests that passed the gate
together put the bucket into debt and the gate stays shut until it is paid (phase 5 review M2).
The debt stops at one request cap's worth (32), so an address is let in again within 34 refills,
about 3.4 minutes at the default 10 a minute (the last failure may land just above the floor), however long a flood of failures was (phase 5
re-review M4).

**IPv6 addresses are grouped by /64** for the per-address limit and the attempt summaries: one
home or server connection usually holds a whole /64, so counting single IPv6 addresses would let
one client pick a fresh address per guess. IPv4 addresses count singly.

**Bounded memory**: the address map holds at most 10,000 entries and drops any entry whose bucket
is full again (idle for a minute) on a sweep every minute. When full, a new address gets no
bucket and is not limited per address until room frees: an address is blocked only by its own
failures (phase 5 review M1, operator, 2026-12-15). A shared overflow bucket was dropped because
a spray of addresses could drain it and lock out every client that had never failed, while
guessing a 32-byte token secret is hopeless at any rate. Token
limiters are dropped when the token is revoked or idle for 10 minutes.

Limits live in memory: a restart resets them (spec Assumptions). They use the monotonic clock.

**Alternatives**: a hand-written fixed-window counter (simple, but allows twice the rate across a
window edge, and is code we would maintain); a persistent limiter (state to protect, no benefit
for a single minter).

## R3. Timeouts as one budget, a request cap and a connection cap

**Decision** (FR-006, milestone 4 phase 6 review note):

| Limit | Value | Why |
|---|---|---|
| `ReadHeaderTimeout` | 5 s | unchanged |
| `ReadTimeout` (headers and body) | 15 s | unchanged; a 16 KiB body needs far less |
| Mint deadline (handler context) | 25 s from the end of the body read | 32 secrets take under 5 s (SC-004 of milestone 4) |
| `WriteTimeout` | 50 s | Go measures it from the end of the headers, so it must cover read (15) + mint (25) + writing the response (10): the response of a mint that completed is never cut off |
| `IdleTimeout` | 60 s | unchanged |
| `MaxHeaderBytes` | 8 KiB | unchanged |
| Requests in progress | 32 | over it: `429 rate_limited`, `Retry-After: 1`, at once |
| Open connections | 256 | over it, `Accept` waits; no new goroutine per extra connection |

The connection cap uses `golang.org/x/net/netutil.LimitListener` (Go team, already in the module
graph, indirect v0.64.0). `internal/archtest`'s confined-imports rule keeps all of `golang.org/x/net`
out of product code, so no other server stack arrives; it gains one narrow entry allowing
`golang.org/x/net/netutil` in `internal/serve` only (found building Phase 1). It sits under TLS, so a slow handshake also holds a slot, and it bounds
the connections that Go's own `400`/`431`/`501`/`505` answers come from (issue #25).

`/healthz` and `/readyz` do not take a request slot: they are constant-time reads of in-memory
state, and a monitor should see readiness even while mints fill the cap. The connection cap and
timeouts still bound them.

**`http_error` events** (Go's server reporting a bad connection) are limited to one line per
10 seconds, with a `suppressed` count on the next line (milestone 4 phase 6 re-review note).

**Alternatives**: `http.TimeoutHandler` (buffers the whole response and writes its own body on
timeout, which would break the error shape of 5.4); making these values settings (section 6.2
shows only the rate limits; fewer knobs).

## R4. Reload: one loop, checked every 30 seconds and on `SIGHUP`

**Decision** (F30, FR-008 to FR-012): a single reload goroutine wakes every 30 s and on `SIGHUP`.
Each pass:

1. **Config**: read `mintmark.yaml`, compare its SHA-256 with the last one seen. If changed,
   parse it with the same parser as startup. A fixed field changed (`name`, `repository`,
   `listen`, `signing_key_file`, `tls` present or absent): refuse, log `config_reload` with
   `outcome: needs_restart` and the fields, keep everything. Invalid: `outcome: refused`, keep
   everything. Valid: swap the config pointer; the logger level, limits and trusted proxies take
   the new values.
2. **TLS pair** (when on): stat both files (R1); if changed, load through `internal/tlskey`.
3. **Trust**: hash the policy, its signature, `.sops.yaml`, its signature and `operator_signers`.
   If any changed, run milestone 4's `loadTrustFiles` unchanged (same code: F62, F86, signatures,
   serial record). Success swaps the trust pointer and logs `config_reload`; failure logs
   `policy_rejected` with the reasons and keeps the last valid trust. A not-ready minter becomes
   ready on success.
4. **Token store and operator keys** for the audit echo (R6).

Unchanged files are not parsed and nothing is logged. A failure is logged once per distinct file
content: the loop remembers the hash that failed and stays quiet until it changes (the
half-written renewal of the spec's edge cases).

**Swapping without mixing** (FR-011): the server holds `atomic.Pointer`s to the config and the
trust. A request reads each pointer once, at its start, and uses only that. Each trust carries a
reference count; the old one's `Close` (which deletes its private copy of `.sops.yaml`) runs when
the last request holding it ends (milestone 4 phase 6 review note).

**Why content hashes and not file-change notifications**: Clarification Q2. Docker single-file
mounts of a replaced file, and editors that write a new file and rename, defeat `inotify`; a hash
of a few small files every 30 s costs nothing.

## R5. The audit record: two files, a lock, and summaries

**Decision** (Clarification Q3 and Q5, N18 to N20, FR-016 to FR-018): a new package
`internal/audit`.

- `Append(dataDir, file, event)` takes an exclusive `flock` on `<data>/audit.lock`, opens the
  file with `O_APPEND|O_CREATE`, mode 0600, writes one line, and releases. The minter and the
  admin commands share it. A write failure returns an error the caller logs once (per failing
  state) and never blocks minting.
- **`audit.jsonl`**: `mint` events for requests with a valid token, `token_created`,
  `token_rotated`, `token_revoked`, `tokens_revoked_all`, `operator_key_added`,
  `operator_key_removed`, `config_reload`, `policy_rejected`, `audit_file_large`. Never rotated.
- **`attempts.jsonl`**: `attempt` and `attempts_summary` events. Before each append under the
  lock, if the file is at least 10 MiB, rename `.4`→`.5` … `.1`→`.2`, file→`.1`, deleting the old
  `.5`. At most 6 files, 60 MiB.
- **Summaries**: per client address (IPv6 by /64, R2) per wall-clock minute, the first
  `auth_failures_per_ip_per_minute` attempts are written singly; later ones are counted. At the
  end of the minute (the reload loop's 30 s tick is too coarse, so a 1 s ticker in the audit
  writer) one `attempts_summary` per address carries `client`, `minute`, `count` and counts per
  code. The map is capped at 1,000 addresses (10,000 until the phase 4 re-review, which bounded a many-address flood to about 1,600 lines a minute); beyond that one summary with `client: "other"`
  counts the rest. The same lines go to stdout, so a flood does not flood the container log either.
- **Size guard** (approved 2026-12-14): the reload loop stats `audit.jsonl`; past 100 MB (10^8
  bytes) it logs `audit_file_large` once a day and `/readyz` adds the warning and shows the size.

## R6. Audit events for admin commands run through `docker exec`

**Decision** (Clarification Q3): `token create`, `rotate`, `revoke` (and `--all`), and
`operator-key add` and `remove` append their own event to `audit.jsonl` through `internal/audit`
after their change is durable, and print as today. The running minter's reload loop keeps a
snapshot of the token store (ids, names, hosts, revoked) and of `operator_signers` (names and
fingerprints); on each pass it diffs and writes the matching `token_*`/`operator_key_*` event to
**stdout only**, with `"source":"seen_by_minter"`, so the file holds each change once. A change
seen at startup is not echoed (the snapshot starts there).

The token store is already re-read on each request by `stat` (milestone 4, R3); the loop uses the
same reader.

## R7. Client address and `trusted_proxies`

**Decision** (FR-025, FR-026, Clarification Q1):

- Config parse refuses an IPv4 prefix shorter than /8 or an IPv6 prefix shorter than /16, at
  startup (fatal) and at reload (refused), naming the line. An IPv4-mapped IPv6 prefix
  (`::ffff:0:0/96` and narrower) is unmapped and judged as IPv4.
- The peer is `RemoteAddr`'s IP, unmapped. If it is not inside a trusted prefix, forwarded
  headers are ignored and the peer is the client.
- From a trusted peer: every `X-Forwarded-For` header is joined in order and split on commas,
  each element trimmed of spaces and tabs only, and parsed with `netip.ParseAddr` (no ports, no
  brackets, no zones, no `unknown`). Any failure: `400 invalid_request`, detail
  `"X-Forwarded-For is not a list of IP addresses"`, recorded as an attempt. Walking from the
  right, the first address not inside a trusted prefix is the client; if all are trusted, the
  leftmost. No header: the peer.
- `X-Forwarded-Proto` from a trusted peer must be `http` or `https` (else `400`) and is logged as
  `scheme` only.

## R8. Health, readiness and `mintmark healthcheck`

**Decision** (N13 to N16, FR-013, FR-014):

- `GET /healthz`: `200`, `text/plain; charset=utf-8`, body `ok\n`.
- `GET /readyz`: JSON, shape in [contracts/health-and-status.md](contracts/health-and-status.md).
  Built from the in-memory state (config pointer, trust pointer, signing key, the token store's
  last status, TLS summary, the audit file's last stat), so it costs one JSON encode.
- `mintmark healthcheck [--config <file>] [--timeout 5s]`: its client lives in `internal/serve`
  (`serve.Healthcheck`), because `internal/archtest` confines `net` and `net/http` to that
  package; `cmd/mintmark` only parses flags and prints. It parses the config, connects to
  the listen address when it is a specific IP (a minter bound only to it answers nowhere else),
  else, for a wildcard or a hostname, the listen port on `127.0.0.1` (`::1` for `::`), and requests
  `/readyz` (phase 6 review L1). With TLS it reads `cert_file` (public), and accepts the server only if its leaf
  certificate's bytes equal that file's leaf: it trusts exactly the configured certificate, so a
  certificate for `mint.example.com` passes on loopback, and the client reads no key; once that certificate has expired the check
  fails, as every real client would (phase 7 review M1). Exit `0` on
  `200`, `1` on anything else (including a connection failure), `2` on usage. Warnings do not
  change the exit code. It prints one line.
- The `Dockerfile` gains `HEALTHCHECK --interval=60s --timeout=5s --retries=3 --start-period=30s
  --start-interval=2s CMD ["/mintmark", "healthcheck"]` (start interval from Docker 25, phase 6
  review N1); section 7.4's compose entry keeps its own `healthcheck`, no longer marked as
  future.

## R9. Discovery and OpenAPI

**Decision** (F35 to F37, FR-019 to FR-021):

- `GET /v1/hosts` and `GET /v1/types` go through the same order as a mint up to readiness
  (concurrency slot, client address, address gate, authenticate, token and global limits,
  readiness), then answer; they produce no `mint` audit event, but a refused one is an attempt.
- The type table moves to `internal/mint` as exported data used by validation and by
  `/v1/types`, so the two cannot differ.
- `/v1/openapi.json` is a hand-written OpenAPI 3.1 document embedded with `go:embed`. A test
  parses it and checks: its paths and methods equal the router's table; every error code of 5.4
  appears and no other; the request schema's patterns, bounds and type enum equal
  `internal/mint`'s; no `servers` entry with an absolute URL (Clarification Q4). Generation from
  code was considered and rejected: it needs a framework or reflection library, and the test gives
  the same guarantee with no dependency.

## R10. `mintmark minter-status` and `rekey --server`

**Decision** (F82, FR-022 to FR-024): `net/http` is confined to `internal/serve` by
`internal/archtest`, so the fetch is `serve.FetchReadiness(ctx, url, allowHTTP)` there, and a new
package `internal/status` holds only the comparison and the report, with no network code:
`GET <server>/readyz` with a 10 s timeout, the response parsed
strictly (unknown fields refused, N3 and constitution III: the client treats the server's answer
as untrusted), then compares `policy.sha256` and `sops_config.sha256` with the local files' SHA-256
(found as the operator commands find them: `--policy`, `MINTMARK_POLICY`, `.mintmark/policy.yaml`;
`.sops.yaml` from the policy's `sops_config_file` resolved in the repository, or
`--sops-config`). `/readyz`'s `503` body is still parsed: a not-ready minter can be out of date too.

- Exit `0` up to date, `1` out of date or not ready (each named), `2` usage, unreachable, or an
  answer that does not parse.
- `http://` refused unless the host is a loopback address or `--allow-http` is given; HTTPS uses
  the system's trust store (`SSL_CERT_FILE` works, as in any Go program).
- `rekey --server <url>` calls the same `Check` after verifying and prints its result inside the
  closing reminder; an unreachable minter is a warning there, not a failure of the re-key.

## R11. Request order

**Decision**: route → `/healthz`, `/readyz`, `/v1/signing-key`, `/v1/openapi.json` answered (no
slot for the first two) → request slot (`429`, attempt) → client address (`400`, attempt) →
address gate, when an `Authorization` header is present (`429`, attempt) → authenticate (`401`,
attempt; draws from the address's failure bucket) → global, then per-token limit (`429`, `mint`
audit event with the token) → readiness (`503`) → the rest of milestone 4's order, unchanged.

The global limit is checked before the per-token one and both reserve together, so a token over
its own limit does not use up the global budget.

## R12. The test kit with TLS

**Decision** (FR-029): `setup.sh --tls` makes a throwaway CA and a certificate for `localhost` and
`127.0.0.1` with `openssl` (present on every platform the kit supports), writes `tls:` into the
local minter's config, and prints the CA path for `curl --cacert`. `minter.sh renew` writes a new
certificate in place, to walk the renewal. The kit's `compose.yaml` gains the `healthcheck`.
Go tests make their certificates with `crypto/x509` and need no `openssl`.

## R13. Settled by the product spec, recorded here

- No path prefix setting (Clarification Q4, N22).
- No metrics endpoint (spec Assumptions).
- Idle memory stays checked by milestone 4's test (spec Assumptions).
