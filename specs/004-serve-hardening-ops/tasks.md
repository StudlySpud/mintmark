---

description: "Tasks for milestone 5: hardening and operations for mintmark serve"
---

# Tasks: hardening and operations for `mintmark serve`

**Input**: Design documents from `specs/004-serve-hardening-ops/`

**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md),
[data-model.md](data-model.md), [contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: Required. The spec asks for them (FR-030) and the constitution makes them the evidence
for every promise (principle IV). Within each phase, write the tests first and see them fail before
the code that makes them pass. Name each test after the requirement it covers, e.g.
`TestReload_FR011_InFlightMintKeepsOldTrust`.

**Organization**: by user story, in the plan's build order (plan, *Build order*): reload first,
because TLS renewal and the admin echo ride on its loop; then audit, limits, health, TLS,
discovery and status. User Stories 2 and 8 share a phase, because the per-address limit needs the
client address.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency on an unfinished task)
- **[Story]**: the user story the task serves (US1 to US8, as in [spec.md](spec.md))
- Paths are from the repository root, per [plan.md](plan.md)

## Rules that apply to every task

- No private key, certificate key, encrypted file, receipt or token is committed. Tests make them
  at run time with `internal/testkit` (TLS pairs with `crypto/x509`).
- The TLS key is loaded only in `internal/tlskey` (invariant 2's named exception, research R1);
  no other code opens or reads it, even to hash it. Every other key rule of milestone 4 stands.
- No generated value, token, token hash, request body or key in any log line, audit or attempts
  file, `/readyz` body, discovery response or command output, at any level (N2). Every test that
  runs the minter goes through `testkit.StartServe`, whose leak scan now covers the data
  directory's audit files too (T003).
- Parsers reject, never repair (N3); each grammar is the one in its contract.
- `go build ./...`, `go vet ./...` and `go test ./...` pass at the end of every task.

---

## Phase 1: Setup (shared infrastructure)

- [X] T001 Check `golang.org/x/time` v0.15.0 and `golang.org/x/net` v0.64.0 are already in the module graph and that Renovate's `config:recommended` covers Go modules in `renovate.json` (research R2, R3). Done: both present; `go mod tidy` would turn an unused direct requirement back into an indirect one, so each moves to direct in `go.mod` in the task that first imports it (T031, T032)
- [X] T002 [P] Add `testkit.NewTestCA`, `TestCA.Issue` (writes or renews `server.crt`/`server.key`) and `IssueTLSPair` (a throwaway CA and a leaf for `127.0.0.1`/`::1`/`localhost`, with options for expiry, mismatched key, no key and key mode) in `internal/testkit/tls.go`, and teach `StartServe` `ServeOptions.CAFile` (https, trusting exactly that CA) and `Minter.Client()`, in `internal/testkit/serve.go`
- [X] T003 [P] Extend `testkit.StartServe`: `Minter.Signal(sig)`, `Minter.LogLines`, `LogLinesOf(event)` and `WaitLog(event, after, timeout)` (block until a new log event appears), `Minter.AuditLines()` and `Minter.AttemptLines()` (parse `audit.jsonl` and `attempts.jsonl*` strictly as JSON lines), and include both files in the cleanup leak scan, in `internal/testkit/serve.go`
- [X] T004 [P] Add an injectable clock (`Now`, tickers) for limits, summaries, daily warnings and the reload loop, in `internal/clock` (shared by `internal/serve` and `internal/audit`), with `clock.Real` set on the server at startup; the production binary always uses the real clock (no flag or environment variable selects another), and `TestFakeClockOnlyInTests` in `internal/archtest/clock_test.go` keeps `clock.Fake` out of product code

**Checkpoint**: the kit can start a TLS minter, signal it, wait on log events and read the audit files; nothing in the minter has changed yet.

---

## Phase 2: Foundational (blocking prerequisites)

### Config (contract: [mintmark-config-changes.md](contracts/mintmark-config-changes.md))

- [X] T005 [P] Write `TestConfig_FR026_TrustedProxiesTooBroad` (`0.0.0.0/0`, `0.0.0.0/7`, `::/0`, `2000::/15`, `::fffe:0:0/95` and the whole mapped space refused naming the line; `/8`, `/16`, `::ffff:10.0.0.0/104` accepted, mapped ranges stored as IPv4) and `TestConfig_FR010_FixedFieldsDiffer` in `internal/config/m5_test.go`, and extend the config fuzz test in `internal/config/config_test.go`
- [X] T006 Add the width rule to `trusted_proxies` parsing (data-model.md *Operational configuration*.`trusted_proxies`; `tls` was never refused by the parser, only by `serve`, which keeps refusing it until T043), and add `Config.FixedFieldsDiffer(other) []string` for `name`, `repository`, `listen`, `signing_key_file` and `tls` presence (data-model.md *Operational configuration*, Reloadable column), in `internal/config/config.go`

### Swappable state (research R4)

- [X] T007 Write `TestTrust_FR011_ReleasedOnlyAfterLastHolder` and `TestTrust_FR011_ConcurrentSwapsAndHolds` (an acquired trust's private `.sops.yaml` copy survives a swap until release, then is deleted) in `internal/serve/state_test.go`
- [X] T008 Put the config and the loaded trust behind `atomic.Pointer`s with a reference-counted trust (data-model.md *Loaded trust*: none → current → retired → closed); every handler takes both once at its start and releases at its end; startup sets them as today, in `internal/serve/state.go`, `internal/serve/http.go`, `internal/serve/mint.go`, `internal/serve/trust.go`

**Checkpoint**: milestone 4's whole suite passes unchanged on the new state holders; the config grammar has the width rule.

---

## Phase 3: User Story 3, changing configuration and trust files without a restart (Priority: P1)

**Goal**: the minter reloads its config, trust files and operator keys every 30 s and on `SIGHUP`, all or nothing, keeping the last valid state (F30).

**Independent Test**: spec, User Story 3.

### Tests for User Story 3

- [X] T009 [P] [US3] Write `TestReload_US3_AC1_NewSignedPolicyApplied` (higher serial, new recipients used by the next mint, `config_reload` logged) and `TestReload_US3_AC2_RejectedPolicyKeepsLast` (unsigned, wrong signer, edited, lower serial, hash mismatch, F62 failure: each logs `policy_rejected`, mints continue with the old recipients) in `internal/serve/reload_test.go`
- [X] T010 [P] [US3] Write `TestReload_US3_AC3_ConfigApplied` (limits, `trusted_proxies`, `log.level`), `TestReload_US3_AC3_InvalidConfigKept`, and `TestReload_FR010_FixedFieldNeedsRestart` (each fixed field) in `internal/serve/reload_test.go`
- [X] T011 [P] [US3] Write `TestReload_US3_AC5_OperatorKeyMakesReady` (not ready, `operator-key add`, ready within one pass with no restart) and `TestReload_US3_AC7_SIGHUPImmediate` and `TestReload_FR012_UnchangedPassSilent` (no log line for a pass that finds nothing changed; a failing file content logged once) in `internal/serve/reload_test.go`
- [X] T012 [P] [US3] Write `TestReload_US3_AC6_NoMixedState`: many concurrent mints while trust and config swap repeatedly; every receipt and file matches exactly one trust state, and no request fails, in `internal/serve/reload_race_test.go` (run under `-race` in CI)

### Implementation for User Story 3

- [X] T013 [US3] Implement the reload loop of research R4 (30 s ticker and `SIGHUP`, content hashes of config, policy, `.sops.yaml`, both signatures and `operator_signers`; trust through milestone 4's `loadTrustFiles` unchanged; config through the startup parser and `FixedFieldsDiffer`; remember failed hashes to log once) in `internal/serve/reload.go`
- [X] T014 [US3] Route `SIGHUP` to the loop instead of Go's default, keep `SIGTERM`/`SIGINT` as today, in `cmd/mintmark/serve.go` and `internal/serve/startup.go`; the not-ready log's `action` now says the minter retries every 30 s
- [X] T015 [US3] Write `config_reload` and `policy_rejected` with the fields of [audit-log.md](contracts/audit-log.md) to stdout (the audit file arrives in T021), in `internal/serve/reload.go`

**Checkpoint**: quickstart part 3 works with a plain-HTTP kit minter. Stop for review.

---

## Phase 4: User Story 5, an audit record that a flood cannot erase (Priority: P1)

**Goal**: N18 to N20 as changed by clarifications Q3 and Q5 (contract: [audit-log.md](contracts/audit-log.md)).

**Independent Test**: spec, User Story 5.

### Tests for User Story 5

- [X] T016 [P] [US5] Write `TestAudit_FR018_ConcurrentAppends` (two processes appending thousands of lines under the lock: every line whole and parseable), `TestAudit_FR018_AttemptsRotate` (at 10 MiB: `.1`…`.5`, oldest deleted, never more than 6 files) and `TestAudit_FR018_AuditNeverRotated`, `TestAudit_FR018_Mode0600`, in `internal/audit/audit_test.go`
- [X] T017 [P] [US5] Write `TestAudit_FR016_SummaryAfterLimit` (injected clock: first N attempts single, then one `attempts_summary` per key per minute with per-code counts; IPv6 keyed by /64; more than 10,000 keys counted as `other`) in `internal/audit/summary_test.go`
- [X] T018 [P] [US5] Write `TestServe_US5_AC1_OneMintEventPerRequest` (every outcome with a valid token: exactly one `mint` line on stdout and in `audit.jsonl`), `TestServe_US5_AC6_AttemptsNotInAudit` and `TestServe_US5_AC5_AuditUnwritableMintContinues` in `internal/serve/audit_test.go`
- [X] T019 [P] [US5] Write `TestTokenCmd_US5_AC2_AuditEvents` (create, rotate, revoke, revoke `--all`: one event each in `audit.jsonl` with `source: command`, never a token or hash) and `TestOperatorKey_US5_AC2_AuditEvents` in `cmd/mintmark/token_test.go` and `cmd/mintmark/operatorkey_test.go`; and `TestServe_US5_AC2_MinterEchoesAdminChange` (the running minter writes the matching event to stdout only, within one pass) in `internal/serve/audit_test.go`

### Implementation for User Story 5

- [X] T020 [US5] Implement `internal/audit`: `Append` under `flock` on `<data>/audit.lock` (data-model.md *Data directory, additions*.`audit.lock`), the attempts rotation (data-model.md *Audit event and refused attempt*), and the per-minute summariser (data-model.md *Attempt counter*), in `internal/audit/audit.go` and `internal/audit/summary.go`
- [X] T021 [US5] Send the minter's audit events (contract table, `audit.jsonl` column) through `internal/audit`, record milestone 4's `401` refusals as `attempt` events in `attempts.jsonl` through the summariser instead of `mint` events, log `audit_write_failed` once per failing state, in `internal/serve/log.go`, `internal/serve/mint.go`, `internal/serve/reload.go`
- [X] T022 [US5] Make the token commands and `operator-key add`/`remove` append their events after the change is durable, in `internal/tokens/store.go`, `cmd/mintmark/token.go`, `cmd/mintmark/operatorkey.go`
- [X] T023 [US5] Add the admin snapshot and diff to the reload loop and echo `token_*` and `operator_key_*` events to stdout with `source: seen_by_minter` (data-model.md *Admin snapshot*), in `internal/serve/adminecho.go`
- [X] T024 [US5] Add the `audit.jsonl` size check to the reload loop: past 100,000,000 bytes, `audit_file_large` once a day (injected clock in tests), with `TestServe_SizeGuard_AuditFileLarge` in `internal/serve/audit_test.go`

**Checkpoint**: every mint and admin change is in `audit.jsonl`; refused attempts are not. Stop for review.

---

## Phase 5: User Stories 2 and 8, limits, caps and the client's real address (Priority: P1, P2)

**Goal**: N5, N6, N9 for every route, and `trusted_proxies` acting (research R2, R3, R7, R11).

**Independent Test**: spec, User Stories 2 and 8.

### Tests

- [X] T025 [P] [US8] Write `TestClientAddr_FR025` (table: untrusted peer ignores headers; trusted peer takes the rightmost untrusted address; all trusted → leftmost; several headers joined; malformed element, port, brackets, zone, `unknown` → `400` recorded as an attempt; `X-Forwarded-Proto` other than `http`/`https` → `400`) and a fuzz test, in `internal/serve/clientaddr_test.go`
- [X] T026 [P] [US2] Write `TestLimits_US2_AC1_PerToken`, `TestLimits_US2_AC2_Global`, `TestLimits_US2_AC3_AuthFailureGateBeforeToken` (a valid token from a blocked address gets `429` too, and nothing is compared), `TestLimits_US2_AC4_ForwardedAddressCounts`, `TestLimits_R2_IPv6GroupedBy64`, and `TestLimits_R2_AddressMapBounded`, and `TestLimits_SC003_FloodDoesNotStarveOthers` (a guessed-token flood from one address while a token on another address mints with no failure; a token over its limit never slows another) (injected clock; `Retry-After` whole seconds ≥ 1), in `internal/serve/limits_test.go`
- [X] T027 [P] [US2] Write `TestCaps_US2_AC6_RequestCap` (33rd concurrent request `429` at once; health endpoints still answer), `TestCaps_US2_AC5_SlowClientsClosed` (slow headers, slow body, idle), `TestCaps_R3_ConnectionCap`, `TestCaps_R3_MintResponseNotCutOff` (slow body plus slow mint within the budget still gets its `201`), and `TestCaps_US2_AC7_GoAnswersBounded` (raw-socket malformed requests count against the connection cap; `http_error` throttled to one line per 10 s with `suppressed`), in `internal/serve/caps_test.go`
- [X] T028 [P] [US2] Extend `TestServe_N9_Headers` to every route and every new status, `429` included, in `internal/serve/dryrun_test.go`
- [X] T029 [P] [US5] Write `TestServe_SC008_FloodSummarised`: 100,000 junk-token requests from one address add nothing to `audit.jsonl`, at most N+1 lines a minute to the attempts record and stdout, and never more than 60 MiB of attempts files, in `internal/serve/flood_test.go` (skipped with `-short`)

### Implementation

- [X] T030 [US8] Implement the client address of research R7 (data-model.md *Client address*) in `internal/serve/clientaddr.go`
- [X] T031 [US2] Implement the three rate limits with `golang.org/x/time/rate` (data-model.md *Rate limit state*), reading limits from the current config so a reload applies them, in `internal/serve/limits.go`
- [X] T032 [US2] Implement the request cap, the `netutil.LimitListener` connection cap and the timeout budget of research R3, and throttle `http_error`, in `internal/serve/http.go`; allow `golang.org/x/net/netutil` in `internal/serve` only in `internal/archtest/keys_test.go`'s confined imports, with the rest of `golang.org/x/net` still refused everywhere, proved by `TestConfinedImports` table cases: `netutil` allowed in `internal/serve`, refused in `internal/verify`, and `golang.org/x/net/http2` still refused in `internal/serve` (phase 1 review N2)
- [X] T033 [US2] Put the request order of research R11 into `ServeHTTP`, recording the new address-gate `429`, cap `429` and forwarded-header `400` as attempts (the `401` path already is, T021) and token-limit `429` as `mint` audit events, in `internal/serve/http.go` and `internal/serve/auth.go`

**Checkpoint**: quickstart parts 4 and 8 work. Stop for review.

---

## Phase 6: User Story 4, monitors and the platform see the minter's health (Priority: P1)

**Goal**: N13 to N16, with the `warnings` list (contract: [health-and-status.md](contracts/health-and-status.md)).

**Independent Test**: spec, User Story 4.

### Tests for User Story 4

- [X] T034 [P] [US4] Write `TestHealth_US4_AC1_Healthz`, `TestHealth_US4_AC2_ReadyzShape` (strict parse of the contract shape, ready and each failing check; loaded hashes and serial; `warnings` empty, and `audit_file_large` and `audit_write_failing` (set, then cleared by the next good write) with status still `200`), and `TestHealth_N16_Cheap` (1,000 requests, each under 50 ms, no rate limit touched), in `internal/serve/health_test.go`
- [X] T035 [P] [US4] Write `TestHealthcheck_US4_AC3` (exit 0 ready, 1 not ready, 1 unreachable, 2 usage; a warning keeps exit 0; listen on all interfaces is reached on loopback) in `internal/serve/healthcheck_test.go` (beside the minter fixture it runs against; listen on all interfaces in `TestHealthcheck_AllInterfaces`)

### Implementation for User Story 4

- [X] T036 [US4] Implement `/healthz` and `/readyz` from in-memory state (data-model.md *Readiness report*; `audit_write_failing` from `Logger.AuditFailing`), outside the request cap, in `internal/serve/health.go`
- [X] T037 [US4] Implement `mintmark healthcheck` (plain HTTP now; TLS in T044): the client as `serve.Healthcheck` in `internal/serve/healthcheck.go` (`net/http` is confined there), flags and output in `cmd/mintmark/healthcheck.go`, with `--help`
- [X] T038 [US4] Add the `HEALTHCHECK` of research R8 to `Dockerfile`, extend `TestDockerfile_FinalStage_N8` in `internal/archtest/dockerfile_test.go`, add the `healthcheck` to `examples/local/compose.yaml`, and make the CI `image` job wait for `healthy` in `.github/workflows/ci.yml`

**Checkpoint**: quickstart parts 2 and 7 work. Stop for review.

---

## Phase 7: User Story 1, native TLS with renewal without a restart (Priority: P1)

**Goal**: N22's native TLS, F30 for the pair, issue #25 (research R1).

**Independent Test**: spec, User Story 1.

### Tests for User Story 1

- [X] T039 [P] [US1] Write `TestTLSKey_FR002_GroupReadableRefusedUnopened` (an `inotify` watch proves the key file is never opened), `TestTLSKey_FR003_Mismatched`, `_Expired`, `_Unparsable`, and `TestTLSKey_Summary` (subject, leaf SHA-256, `not_after`; no key material) in `internal/tlskey/tlskey_test.go`
- [X] T040 [P] [US1] Write `TestTLS_US1_AC1_ServesHTTPSOnly`, `TestTLS_US1_AC3_RenewalNoRestart` (new connections get the new leaf; an open connection keeps working; run both for a renewal rewritten in place, the certificate then the key, and for one swapped atomically by writing temporary files and renaming them, through a new `TLSOptions.Atomic` in `internal/testkit/tls.go`, phase 1 review L3), `TestTLS_US1_AC4_BrokenReplacementKeepsOld` (each broken kind, logged once), `TestTLS_US1_AC5_ExpiryWarning` (injected clock: warning log daily and `tls_certificate_expiring` in `/readyz`), `TestTLS_US1_AC6_PlainHTTPRefused`, and `TestTLS_FR004_GoDefaults` (a TLS 1.1 client is refused; no cipher or version setting exists in the config grammar) in `internal/serve/tls_test.go`
- [X] T041 [P] [US1] Extend `internal/archtest/keys_test.go`: the TLS-key functions of research R1 appear only in `internal/tlskey`; private-key parsers nowhere else; show the test fails on a planted call

### Implementation for User Story 1

- [X] T042 [US1] Implement `internal/tlskey` (data-model.md *TLS pair*): stat-before-open mode check, `tls.LoadX509KeyPair`, expiry refusal, the public summary, stat-based change detection, in `internal/tlskey/tlskey.go`
- [X] T043 [US1] Serve TLS through `GetCertificate` on the atomic pair, start-up step 5a of the contract, and reload of the pair in the loop (`tls_reloaded`, `tls_reload_refused`, `tls_certificate_expiring`), in `internal/serve/tls.go`, `internal/serve/startup.go`, `internal/serve/reload.go`
- [X] T044 [US1] Teach `mintmark healthcheck` TLS, trusting exactly the configured leaf (research R8), with `TestHealthcheck_US1_TLSPinnedLeaf` (passes with a certificate for another name; fails against a different certificate) in `internal/serve/healthcheck.go`, `cmd/mintmark/healthcheck.go` and `internal/serve/healthcheck_test.go` (the minter's fixture lives there)
- [X] T045 [US1] Add `setup.sh --tls`, `minter.sh renew` and `minter.sh reload` (contract: [test-kit-changes.md](contracts/test-kit-changes.md)) in `examples/local/`, with the kit test covering a renewal in `internal/testkit/kit_test.go`

**Checkpoint**: quickstart part 1 works; issue #25's points are all met. Stop for review.

---

## Phase 8: User Stories 6 and 7, discovery and the minter's status (Priority: P2)

**Goal**: F35 to F37 and F82 (contracts: [mint-api-changes.md](contracts/mint-api-changes.md), [health-and-status.md](contracts/health-and-status.md)).

**Independent Test**: spec, User Stories 6 and 7.

### Tests

- [ ] T046 [P] [US6] Write `TestDiscovery_US6_AC1_HostsForToken` (only the token's hosts the policy names; templates filled; loaded hashes; a host dropped by a reload disappears), `TestDiscovery_US6_AC2_Types` (equals `internal/mint`'s table), `TestDiscovery_US6_AC4_NotReady` in `internal/serve/discovery_test.go`
- [ ] T047 [P] [US6] Write `TestOpenAPI_FR021_MatchesServer` (paths and methods equal the router; error codes equal 5.4's; request patterns, bounds and type enum equal `internal/mint`; no absolute `servers` URL) and show it fails when a route is added without the document, in `internal/serve/openapi_test.go`
- [ ] T048 [P] [US7] Write `TestMinterStatus_US7_AC1_UpToDate`, `_AC2_OutOfDate` (each file named, both hashes), `_NotReady`, `_Unreachable` (exit 2), `_StrictParse` (an unknown field or wrong type in `/readyz` → exit 2), and `TestMinterStatus_US7_AC4_HTTPRefused` in `cmd/mintmark/status_test.go`
- [ ] T049 [P] [US7] Write `TestRekey_US7_AC3_ServerCheck` (out of date before reload, up to date after; unreachable is a warning and the re-key's exit status is unchanged) in `cmd/mintmark/rekey_test.go`

### Implementation

- [ ] T050 [US6] Export the type table from `internal/mint` and use it for validation and `/v1/types`; implement `/v1/hosts` and `/v1/types` through the request order of research R11, in `internal/mint/types.go` and `internal/serve/discovery.go`
- [ ] T051 [US6] Write the OpenAPI 3.1 document and serve it with `go:embed`, in `internal/serve/openapi.json` and `internal/serve/discovery.go`
- [ ] T052 [US7] Implement `serve.FetchReadiness` (the strict `/readyz` client) in `internal/serve/status_client.go`, `internal/status.Compare` and its report (research R10, no network code), and `mintmark minter-status` with `--help` naming the "Updating the minter after a re-key" runbook, in `internal/status/status.go` and `cmd/mintmark/status.go`
- [ ] T053 [US7] Add `--server` and `--allow-http` to `mintmark rekey`, printing the check inside the closing reminder, in `internal/operator/rekey.go` and `cmd/mintmark/rekeymove.go`

**Checkpoint**: quickstart parts 5 and 6 work. Stop for review.

---

## Phase 9: Polish and cross-cutting concerns

- [ ] T054 [P] Extend the leak tests to every new output: `/readyz`, discovery responses, `minter-status`, `healthcheck`, the audit and attempts files, at every log level, in `internal/serve/leak_test.go` and `cmd/mintmark/status_test.go`
- [ ] T055 [P] Confirm `TestServe_SC004_Performance` still passes (idle memory, start time), and add the health-endpoint timing of SC-005, in `internal/serve/perf_test.go`
- [ ] T056 [P] Copy the contracts into `docs/reference/`: fold `mintmark-config-changes.md` into `mintmark-config.md`, `mint-api-changes.md` into `mint-api.md`, add `health-and-status.md` and `audit-log.md`, fold `test-kit-changes.md` into `test-kit.md`, update `docs/reference/README.md`; remove every "arrives in milestone 5" placeholder from the reference and from error messages
- [ ] T057 [P] Update `docs/operator-guide.md` (FR-028): native TLS and a reverse proxy as equal choices; the prefix strip for Caddy, Traefik and nginx; runbooks "Replacing the TLS certificate" and "Reloading configuration and trust files"; mount directories, not single files, for anything that changes while running; "Updating the minter after a re-key" revised for reload and `minter-status`; the emergency stop's in-flight note (F24); a monitoring section (Komodo's health status; Gatus `[STATUS] == 200` and `len([BODY].warnings) == 0`); the audit and attempts files, and moving `audit.jsonl` aside; the `audit_write_failing` warning clears at the minter's next audit write, so after fixing the disk or permissions send a dry-run mint (`"dry_run": true`) to clear it at once (phase 4 re-review); the connection cap of 256 is shared by all clients, so one host holding idle keep-alive connections can make others wait, and facing an untrusted network a reverse proxy should limit connections per client (phase 5 review N2); a deployment through a chain of proxies, with an example of Cloudflare (optionally Cloudflare Access) to a tunnel (Cloudflare Tunnel or Pangolin) to an on-site reverse proxy to the minter: only the hop that connects to the minter goes in `trusted_proxies`, and every hop must pass the real client address along (for example the reverse proxy restoring it from `CF-Connecting-IP` into `X-Forwarded-For`), or every request counts as the tunnel's address (operator, 2026-12-15); the public route forwards only `/v1/*`, with why `/healthz` and `/readyz` stay off the internet (they show the loaded policy's hashes and signers and the audit file's size), and `minter-status` and `rekey --server` run against the LAN or VPN address (phase 6 review M1, operator, 2026-12-15); the certificate runbook: a tool that rewrites the certificate and then the key in place can cause one harmless `tls_reload_refused` ("does not match") before the next check loads the pair, renaming tools do not; and the image runs as a non-root user, so a deploy hook copies certbot's root-owned pair into a directory the minter's user owns, the key mode 0600 (phase 7 review N1, N2)
- [ ] T058 [P] Update `README.md` (native TLS, monitoring, the audit record, the new commands; remove the milestone 5 placeholders) and `AGENTS.md`'s "Building and testing" for milestone 5; update product spec section 7.4's compose entry so its `healthcheck` is no longer marked as future
- [ ] T059 [P] Add the milestone's lines under *Unreleased* in `CHANGELOG.md`
- [ ] T060 Open GitHub issues naming milestone 6 or 7 for anything deferred while building; the milestone pull request closes #24 and #25 ("Closes")
- [ ] T061 Finish the milestone (AGENTS.md step 4): `/speckit-converge` and its appended tasks; `/code-review` and `/security-review` on the branch with every confirmed finding fixed by a regression test shown to fail without its fix; prove the new tests bite (step 3), and the deliberately failing draft pull request for CI only with the operator's go-ahead; walk `quickstart.md` by hand against the built binary; then the milestone pull request, only with the operator's go-ahead

---

## Dependencies and execution order

### Phase dependencies

- **Setup (Phase 1)**: none.
- **Foundational (Phase 2)**: after Setup; blocks every story.
- **US3 (Phase 3)**: after Foundational; the reload loop is used by US5 (echo, size guard) and US1 (renewal).
- **US5 (Phase 4)**: after US3.
- **US2 and US8 (Phase 5)**: after US5 (attempts are recorded through `internal/audit`).
- **US4 (Phase 6)**: after Phase 5 (health endpoints sit outside the request cap).
- **US1 (Phase 7)**: after US3 and US4 (renewal in the loop; healthcheck over TLS).
- **US6 and US7 (Phase 8)**: after Phase 5 (discovery goes through the limits) and US4 (`minter-status` reads `/readyz`).
- **Polish (Phase 9)**: after all stories; T061 last.

### Within each phase

Tests first, failing; then the code; checkpoint with build, vet, test, and CI on the pushed branch,
then a fresh review before the next phase (the project's process since milestone 4).

### Parallel opportunities

- Phase 1: T002, T003, T004 together after T001.
- Phase 2: T005 and T007 together.
- Each phase's test tasks marked [P] start together.
- Phase 9: T054 to T059 together.

### Parallel example: Phase 5 tests

```text
T025 clientaddr_test.go   T026 limits_test.go   T027 caps_test.go   T028 dryrun_test.go   T029 flood_test.go
```

## Implementation strategy

### MVP first

1. Phases 1 and 2.
2. Phase 3 (US3). **Stop and validate**: a signed policy reloads without a restart, and a bad one
   never stops minting.

### Incremental delivery

3. Phase 4 (US5): the audit record.
4. Phase 5 (US2, US8): limits and proxies.
5. Phase 6 (US4): health.
6. Phase 7 (US1): native TLS.
7. Phase 8 (US6, US7): discovery and status.
8. Phase 9, then the milestone's pull request.

### Suggested review points for the operator

- After each phase: the fresh code and security review.
- After Phase 4: the two audit files, in the data directory of a kit minter that was flooded.
- After Phase 7: a renewal walked by hand with `minter.sh renew`.
- Before merge: the milestone pull request, with the reviews from T061.
