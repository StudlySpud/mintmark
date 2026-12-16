---

description: "Tasks for milestone 4: mintmark serve, minting with tokens"
---

# Tasks: `mintmark serve`, minting with tokens

**Input**: Design documents from `specs/003-serve-mint-tokens/`

**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md),
[data-model.md](data-model.md), [contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: Required. The spec asks for them (FR-024 to FR-026) and the constitution makes them the
evidence for every promise (principle IV). Within each phase, write the tests first and see them
fail before the code that makes them pass. Name each test after the requirement it covers, e.g.
`TestMint_F27_UnknownHostSameAsUnpermitted` (FR-026).

**Organization**: by user story, after shared setup and foundations. User Story 5 (F86) comes
first among the stories because every later test signs policies with its new keys (plan, phases
of work).

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency on an unfinished task)
- **[Story]**: the user story the task serves (US1 to US6, as in [spec.md](spec.md))
- Paths are from the repository root, per [plan.md](plan.md)

## Rules that apply to every task

- No private key, encrypted file, receipt or token is committed. Tests make them at run time with
  `internal/testkit`.
- Product code never opens a private key: the minter's signing and key generation go through
  `internal/sign` (`ssh-keygen`) (invariant 2, research R2). The minter never decrypts and holds
  no age private key (invariant 1).
- No generated value in any log, error, receipt, response field other than `file`, or file in the
  data directory (N2, F8). Every test that runs the minter goes through `testkit.StartServe`,
  which scans for every value (research R13).
- Parsers reject, never repair (N3); each grammar is the one in its contract.
- `go build ./...`, `go vet ./...` and `go test ./...` pass at the end of every task.

---

## Phase 1: Setup (shared infrastructure)

- [X] T001 Add the multi-stage `Dockerfile` of research R9 (Go builder; `debian:13.x-slim` final with `openssh-client` from apt and a system user 65532; each pinned by digest; a `/data` directory owned by 65532 and no `VOLUME`; setuid and setgid bits stripped; entrypoint `/mintmark`, command `serve`) at the repository root
- [X] T002 [P] Add Renovate rules pinning and grouping the two base-image digests, and grouping the `golang` image with go.mod's toolchain directive, in `renovate.json`, with `TestRenovate_BaseImagesGrouped`, `TestDockerfile_BasesPinned_N10`, `TestDockerfile_GoMatchesToolchain` and `TestDockerfile_FinalStage_N8` in `internal/archtest/dockerfile_test.go`
- [X] T003 [P] Add an `image` CI job that builds the `Dockerfile` (no push), signs and verifies with the image's `ssh-keygen` under `--read-only --cap-drop ALL`, checks uid 65532 and that `--read-only` leaves the root filesystem unwritable, in `.github/workflows/ci.yml`, actions pinned by commit; extend `TestWorkflows_CIRunsEverything_FR021` in `internal/archtest/workflows_test.go`
- [X] T004 Add `testkit.StartServe(t, opts)` and `RunServe` in `internal/testkit/serve.go`: writes `mintmark.yaml` (with a free loopback address) and takes caller-prepared policy, `.sops.yaml` and data directory paths, runs the built binary's `serve` in its own process group, waits (bounded, with a timed-out client) for its `ready`/`not_ready` log event and an HTTP answer, captures stdout and stderr, and on cleanup stops it (SIGTERM, then killing the group) and leak-scans all output and every response body, the readiness probe included; tested against `internal/testkit/testdata/fakeserve`
- [X] T005 Add `Minter.Do` and `Minter.Mint(token, request)`, `testkit.RegisterValue(t, v)` (registered values join the canaries in `CheckNoLeak`) and `testkit.DecryptValues(t, file, key)` in `internal/testkit/serve.go` and `internal/testkit/run.go`: the latter decrypts a minted file with the pinned `sops` and registers its value, never printing a line it cannot parse (research R13)

**Checkpoint**: the test kit can start, wait for, stop and leak-scan a server process (shown against a stand-in server until `serve` exists in Phase 4); the image builds in CI and signs with its own `ssh-keygen`.

---

## Phase 2: Foundational (blocking prerequisites)

### `internal/config` (contract: [mintmark-config.md](contracts/mintmark-config.md))

- [X] T006 [P] Write grammar tests in `internal/config/config_test.go` for every key, default and refusal of the contract (unknown, duplicate, anchors, tags, CR, over 64 KiB, bad `name`, `listen`, CIDR, `limits`, `log.level`, relative `signing_key_file`), plus `FuzzConfigParse`
- [X] T007 [P] Implement `config.Parse` in `internal/config/config.go`, node walk as `internal/policy/parse.go` does (data-model.md Operational configuration), returning `tls` parsed so `serve` can refuse it (spec FR-004); the document-level rules both files share (UTF-8, LF, one document, no anchors, aliases, tags, merge keys or block scalars) moved into `internal/yamlstrict`, which the policy parser now uses too

### F86 in `internal/policy` (contract: [policy-format-changes.md](contracts/policy-format-changes.md))

- [X] T008 [P] Write tests in `internal/policy/f86_test.go` for `serial` and `sops_config_sha256`: missing, wrong type, sign, leading zero, `_`, out of range, uppercase hex; the hash check against `.sops.yaml` bytes; `CheckOrder(base, next)` (data-model.md Policy.serial, Policy.sops_config_sha256)
- [X] T009 Implement both keys in `internal/policy/parse.go`, the hash check in `internal/policy/check.go`, and `policy.CheckOrder` in `internal/policy/order.go`. Both keys are parsed and validated when present; a policy without them still parses until T023 gives every milestone 3 fixture both keys, when T022 makes them required (so the milestone 3 suite stays green between phases). `CheckSopsConfig` already refuses a policy without the hash, and `CheckOrder` treats a base without a serial as first setup
- [X] T010 Add `policy.Load(policyPath, sopsPath, operatorSigners)` in `internal/policy/load.go`: reads both files and signatures, checks signatures against the given operator keys, runs `Check` and the hash check, returns the loaded trust of data-model.md (Loaded trust) or every reason it is not loadable; tests in `internal/policy/load_test.go`

### Minter signing in `internal/sign` (research R2)

- [X] T011 [P] Write tests in `internal/sign/minter_test.go`: `GenerateKey` makes an ed25519 pair with mode 0600 and a `.pub`; `SignAs` output verifies with `ssh-keygen -Y verify` under `mintmark/v1`; stderr is captured, never written to the process's; a hung `ssh-keygen` (fake on `PATH`) is stopped by the context timeout; the private key file is never opened by the test process (milestone 3's watch)
- [X] T012 Implement `sign.GenerateKey(ctx, path, comment)` and `sign.SignAs(ctx, keyPath, namespace, msg)` in `internal/sign/minter.go`

### `internal/mint` request grammar and generators (research R5, R6; contract: [mint-api.md](contracts/mint-api.md))

- [X] T013 [P] Write tests in `internal/mint/request_test.go` for every 5.2 rule and every step-5 refusal of the contract (duplicate key at depth, invalid UTF-8, unknown field, wrong type, trailing data), each failure naming the JSON path and rule and never the value; plus `FuzzRequestParse` asserting no panic and no submitted string in any error
- [X] T014 Implement `mint.ParseRequest(body, policy)` in `internal/mint/request.go` (one token walk that finds duplicate keys, unknown fields, wrong types and trailing data with their exact paths, then validation in contract order, service prefix per F64). An unknown field is reported at its containing object's path (`secrets[0]`), so no submitted key name appears in an error; a `\u` escape of a lone surrogate is refused rather than decoded as U+FFFD
- [X] T015 [P] Write tests in `internal/mint/generate_test.go`: each type's length, alphabet and bounds; alphanumeric chi-square over 100,000 characters; UUID version and variant bits; no `$`, quote, space or `#` in any output
- [X] T016 Implement the generators of F3 in `internal/mint/generate.go` with `crypto/rand` only and rejection sampling (research R6)

**Checkpoint**: config, policy F86 keys, minter signing, request parsing and generation all pass their tests; nothing serves yet.

---

## Phase 3: User Story 5, an older signed policy or `.sops.yaml` cannot be brought back (Priority: P1)

**Goal**: F86 everywhere milestone 3 reads or writes the policy.

**Independent Test**: a repository history with two signed pairs; `verify --base`, `policy check` and `sign` against restored older files.

### Tests for User Story 5

- [X] T017 [P] [US5] Write `TestSign_F86_SetsSerialAndHash` and `TestSign_F86_SopsAloneRefused` in `cmd/mintmark/sign_test.go`: serial base+1 (1 when missing), hash of the signed `.sops.yaml`, every other byte and comment kept, plan shows both (US5/AC1)
- [X] T018 [P] [US5] Write `TestRekey_F86_AlwaysSignsPolicy` in `cmd/mintmark/rekey_test.go` (US5/AC1)
- [X] T019 [P] [US5] Write `TestVerify_F86_HashMismatch`, `TestVerify_F86_RestoredSopsAlone`, `TestVerify_F86_RestoredPair`, `TestVerify_F86_FirstPolicyAnySerial`, `TestVerify_F86_WrongRepository`, `TestVerify_F86_BaseNeedsRepository` and `TestVerify_F86_PolicyOutsideRepoWithBase` in `internal/verify/f86_test.go`, and `TestPolicyCheck_F86_HashMismatch` in `cmd/mintmark/policy_test.go` (US5/AC2, AC3, AC6)

### Implementation for User Story 5

- [X] T020 [US5] Make `mintmark sign` set `serial` and `sops_config_sha256` (two-line rewrite, research R12) and refuse `.sops.yaml` without the policy, in `internal/operator/sign.go`
- [X] T021 [US5] Make `mintmark rekey` sign the policy every time it signs `.sops.yaml`, with both keys in its plan, in `internal/operator/rekey.go`
- [X] T022 [US5] Add the hash check to `policy check` and `verify` check 8, and the serial order to `verify --base`'s signed exception, in `internal/operator/policycheck.go` and `internal/verify/opsig.go`; make `serial`, `sops_config_sha256` and `repository` required in the grammar, with no upgrade path (the operator, 2026-12-14). `CheckOrder` has two base states: no policy in the base (first setup, any serial) or a base with serial N; a base policy that does not parse or is a symbolic link is a hard failure, never first setup (Phase 2 review L3). Repository binding (FR-019a): `verify --repository`, required with `--base`, `policy.CheckRepository`, `policy.Load` taking the expected repository, and `repository` required in `mintmark.yaml` (`internal/config`)
- [X] T023 [US5] Re-sign every policy fixture made by tests through `internal/testkit` helpers so they carry both keys, in `internal/testkit/operatorfiles.go`, and make `examples/local/setup.sh` produce them (it signs through `mintmark sign`)

**Checkpoint**: the whole milestone 3 suite passes with F86; restored policies fail in CI.

---

## Phase 4: User Story 4, a new minter starts safely and tells the operator what it still needs (Priority: P1)

**Goal**: `serve` startup, readiness, the signing key, the serial record, N8.

**Independent Test**: start `serve` under each fatal and not-ready condition of contract `mintmark-config.md` and check exit or `503`.

### Tests for User Story 4

- [X] T024 [P] [US4] Write `TestServe_6_3_Fatal` (table: bad config, unknown key, bad name, `tls` present, signing key file group-readable, missing `.pub`, a signing key with a passphrase or in the wrong format (startup signs a probe message and verifies it against the `.pub`, Phase 2 review L1), a generated key whose `.pub` is missing after an interrupted generation (the error says to remove the key so it is generated again, or restore its `.pub`, Phase 2 review L2), data dir not writable; `/etc/sops/audit.yaml` present, by running the binary under `unshare --user --map-root-user --mount` with a bind-mounted file, skipped with a reason where user namespaces are unavailable, and no test-only hook in product code) in `internal/serve/startup_test.go` (US4/AC1)
- [X] T025 [P] [US4] Write `TestServe_6_3_NotReady` (no operator key; policy or `.sops.yaml` missing, unsigned, wrong key, wrong namespace, edited; F62 failure; hash mismatch; a different `--sops-config` file; the minter's own signing key also listed in `operator_signers`, invariant 7) in `internal/serve/startup_test.go`: process stays up, mint answers `503`, log names each reason (US4/AC2, FR-003)
- [X] T026 [P] [US4] Write `TestServe_F86_SerialRecord` covering every row of data-model.md's Policy serial record table across restarts, in `internal/serve/serial_test.go` (US5/AC4, AC5)
- [X] T027 [P] [US4] Write `TestServe_F31_GeneratedKeyReused`, `TestServe_F31_SuppliedKey`, `TestServe_F33_SigningKeyEndpointMatchesShow`, `TestSigningKeyShow_NoKeyGeneratesNothing` and `TestServe_F32_NoPrivateKeyOpened` in `internal/serve/signingkey_test.go` (US4/AC3 to AC5, FR-025)
- [X] T028 [P] [US4] Write `TestServe_N8_NotDumpableNoCore` (reads `/proc/<pid>/limits` and the owner of `/proc/<pid>/environ`, research R8) and `TestMain_N23_NoSubcommandStartsNothing` in `internal/serve/n8_test.go` and `cmd/mintmark/main_test.go` (US4/AC6, AC7)

### Implementation for User Story 4

- [X] T029 [US4] Implement startup steps 1 to 6 of the contract in `internal/serve/startup.go` (data-model.md Signing key), with step 5 signing and verifying a probe message so a key `ssh-keygen` cannot use without a terminal is fatal ("the signing key must have no passphrase"); `internal/sign` runs the minter's `ssh-keygen` with a minimal environment (`PATH`, `HOME`, no `SSH_AUTH_SOCK`) (Phase 2 review L1, L2)
- [X] T030 [US4] Implement trust loading (step 7) with `policy.Load` given the config's `repository` (F86), refusing a signing key that is also an operator key, and the serial record (research R4; data-model.md Policy serial record.serial, Policy serial record.policy_sha256) in `internal/serve/trust.go` and `internal/serve/serial.go`
- [X] T030a [US4] Document recovering from a serial set far too high, by a typo or by a key later found compromised, which otherwise blocks every later policy, in `docs/operator-guide.md`'s "Revoking a compromised operator key": at the minter, reset the serial record (`<data>/policy-state.json`); in CI, which compares with the base branch's policy, remove the policy in one reviewed change (which CI fails, for the operator to merge deliberately) and add it back as first setup in the next (Phase 3 review L6, re-review leftover 1)
- [X] T031 [US4] Implement the HTTP server skeleton of research R7 (routes, 404/405, `Cache-Control`, no banner, fixed timeouts, graceful shutdown) and `GET /v1/signing-key` in `internal/serve/http.go`
- [X] T032 [US4] Add `mintmark serve` and `mintmark signing-key show` with `--help` naming their runbooks in `cmd/mintmark/serve.go` and `cmd/mintmark/signingkey.go`
- [X] T033 [US4] Add the JSON-lines logger with the events of the contract and no value-bearing field in `internal/serve/log.go`

**Checkpoint**: a minter starts, becomes ready on a signed policy, and answers `/v1/signing-key`; mint is routed but returns `503` until tokens exist.

---

## Phase 5: User Story 3, the operator issues, lists and revokes tokens (Priority: P1)

**Goal**: the token store and commands, and authentication in `serve`.

**Independent Test**: run the token commands on a data directory, then check each token's effect on a running minter.

### Tests for User Story 3

- [X] T034 [P] [US3] Write store tests in `internal/tokens/store_test.go`: strict parse of `tokens.json` and `token-usage.json` (unknown field, duplicate id or name), atomic write, a broken file never rewritten, concurrent `create`/`revoke` under flock (data-model.md Token.id, Token.name, Token.sha256, Token.hosts, Token.expires, Token.revoked)
- [X] T035 [P] [US3] Write `TestToken_F20_Format`, `TestToken_F21_OnlyHashStored`, `TestToken_N4_ConstantTimeAndDummyCompare` and `FuzzTokenParse` in `internal/tokens/token_test.go`
- [X] T036 [P] [US3] Write command tests in `cmd/mintmark/token_test.go`: `TestTokenCreate_F19_NameHeldUntilRevoked`, `TestTokenCreate_F22_UnknownHostRefused`, `TestTokenCreate_F22_NoValidPolicyRefused`, `TestTokenCreate_F23_DefaultAndNoExpiry`, `TestTokenList_F26_NeverShowsTokenOrHash`, `TestTokenRevoke_F24_All` (US3/AC1 to AC4, AC7)
- [X] T037 [P] [US3] Write `TestServe_F24_RevokeNextRequest`, `TestServe_F24_RevokeAllSurvivesRestart`, `TestServe_F23_Expired`, `TestServe_5_4_OneUnauthorizedForAll`, `TestServe_F26_LastUsedWritten` and `TestServe_TokenStoreUnreadableNotReady` (store made unreadable while running: next mint `503`, logged; readable again: served) in `internal/serve/auth_test.go` (US3/AC5, AC6; US2/AC1)

### Implementation for User Story 3

- [X] T038 [US3] Implement the token grammar, generation and constant-time check (research R3) in `internal/tokens/token.go`
- [X] T039 [US3] Implement the store (flock, atomic write, reread on `stat` change, usage file) in `internal/tokens/store.go`
- [X] T040 [US3] Add `mintmark token create|list|revoke` per contract `token-commands.md`, `create` loading the policy through `policy.Load` with the config's `repository` (research R11, F86), in `cmd/mintmark/token.go`
- [X] T041b [US3] Names reusable once revoked, and `mintmark token rotate <name>` (F19, F25 as revised 2026-12-14; contract `token-commands.md`), tested by `TestTokenRotate_F25` in `cmd/mintmark/token_test.go`
- [X] T041 [US3] Add authentication and the usage recorder (data-model.md Token.last_used) to `serve`, in the order of contract `mint-api.md`, in `internal/serve/auth.go`

**Checkpoint**: tokens authenticate; revocation and the emergency stop work against a running minter.

---

## Phase 6: User Story 1, an agent mints a secret it never sees, and CI accepts it (Priority: P1) 🎯 MVP

**Goal**: `POST /v1/mint` end to end.

**Independent Test**: mint with a token, write the files into a test repository, `verify` with and without `--base`, decrypt with the pinned `sops`.

### Tests for User Story 1

- [X] T042 [P] [US1] Write `TestMint_F4_OneFilePerSecret`, `TestMint_F3_DecryptsToRequestedTypeAndSize` and `TestMint_F10_FreshValues` in `internal/serve/mint_test.go` (US1/AC1, AC3, AC6)
- [X] T043 [P] [US1] Write `TestMint_F14_VerifyPasses` and `TestMint_F59_VerifyBasePasses` in `internal/serve/mint_verify_test.go`: files written into a `testkit.Repo`, `testkit.Verify` both ways (US1/AC2)
- [X] T043a [US1] Add `requester_id` (the token's id, `^tok_[A-Za-z0-9]{22}$`, required, after `requester`) to the `mintmark/v1` receipt grammar in `internal/receipt`, the verifier, `testkit.Mint` and every receipt fixture, and to `docs/reference/` (F11 as revised 2026-12-14; no compatibility path, nothing was deployed)
- [X] T044 [P] [US1] Write `TestMint_F11_ReceiptFormatAndSignature` (exact fields, `requester` = token name, `requester_id` = token id, `minted_by` = config name, `ssh-keygen -Y verify`) in `internal/serve/mint_test.go` (US1/AC4)
- [X] T045 [P] [US1] Write `TestMint_N12_SopsCompatibility` (decrypt with every key to exact bytes; same `sops_` metadata keys in the same order as `sops encrypt --input-type dotenv`), `TestMint_N12_PostQuantum` and `TestMint_F5_PartialEncryptionRulesIgnored` in `internal/mint/sops_compat_test.go` (US1/AC5, FR-024)
- [X] T046 [P] [US1] Write `TestMint_F8_NoValueAnywhere` (every log level, data directory scanned after mints) in `internal/serve/leak_test.go` (US1/AC7)

### Implementation for User Story 1

- [X] T047 [US1] Implement render and encrypt per research R1 (recipients only from loaded trust, recipient kinds re-checked, buffers and data key overwritten) in `internal/mint/encrypt.go`
- [X] T048 [US1] Implement the per-secret pipeline (generate, render, encrypt, parse back with `sopsfile.Parse`, `ContentHash`, receipt manifest with `receipt.Emit`, `sign.SignAs`) and all-or-nothing assembly in `internal/mint/mint.go`
- [X] T049 [US1] Implement the mint handler (steps 3 to 8 of contract `mint-api.md`, path and receipt path from the template, `201` body, the `mint` log line) in `internal/serve/mint.go`

**Checkpoint (MVP)**: an authorised `curl` mints a file that `mintmark verify` accepts (section 14's outcome).

---

## Phase 7: User Story 2, the minter refuses what it should, and says nothing it shouldn't (Priority: P1)

**Goal**: every refusal and the error contract.

**Independent Test**: one request per counterexample against a running minter.

### Tests for User Story 2

- [X] T050 [P] [US2] Write `TestMint_5_2_EachRuleRefused` (table of every 5.2 counterexample, each `400` naming path and rule, no value echoed, nothing minted, no `mint` line with hashes) in `internal/serve/refuse_test.go` (US2/AC3)
- [X] T051 [P] [US2] Write `TestMint_F27_UnknownHostSameAsUnpermitted`, `TestMint_5_4_TooLarge`, `TestMint_5_4_UnsupportedMediaType`, `TestMint_5_4_NotReadyAfterAuth` and `TestServe_5_1_UnroutedAndMethods` in `internal/serve/refuse_test.go` (US2/AC2, AC4, AC5)
- [X] T052 [P] [US2] Write `TestMint_F9_DryRunGeneratesNothing` and `TestServe_N9_Headers` (every response of every test above) in `internal/serve/dryrun_test.go` (US2/AC6, AC7)
- [X] T053 [P] [US2] Write `TestMint_F29_NonAgeRecipientRule` (not ready at load) and `TestMint_5_4_InternalErrorNoFiles` (a fake `ssh-keygen` on `PATH` that signs the first secret and fails the second: `500`, no file, cause in the log only) in `internal/serve/refuse_test.go` (edge cases)

### Implementation for User Story 2

- [X] T054 [US2] Implement the error writer and the content-type, size, dry-run and host-permission steps of contract `mint-api.md` in `internal/serve/mint.go`, with the error writer in `internal/serve/http.go` (Phase 6 built these steps in T049; T050–T053 found no gap; every response's headers are now checked by `testkit.CheckResponseHeaders` in `Minter.Do`)
- [X] T055 [US2] Make every error path log by error type and field path only, never `%v` of a SOPS or request error that may hold input, in `internal/serve/mint.go` and `internal/mint/mint.go`

**Checkpoint**: every counterexample is refused as the contract says; leak scans pass on every path.

---

## Phase 8: User Story 6, a newcomer runs the whole minting path on one computer (Priority: P2)

**Goal**: the kit's minter, the image in use, and issue #19.

**Independent Test**: the quickstart on a clean machine.

- [X] T056 [US6] Extend `examples/local/setup.sh` per contract `test-kit.md`: `minter/` with both config files and data directory, `operator-key add`, a token from `token create`, `minter.sh`, `compose.yaml`
- [X] T057 [US6] Write `minter.sh` (start, stop, status, logs; waits for `/v1/signing-key`) in `examples/local/minter.sh`
- [X] T058 [US6] Write `examples/local/compose.yaml` per section 7.4's reference entry and contract `test-kit.md`, including `ulimits: { core: 0 }` and `mem_limit` with an equal `memswap_limit` (no swap, N8)
- [X] T059 [US6] Extend the kit's test in `internal/testkit/kit_test.go`: run the kit, `minter.sh start`, mint with the kit's token over HTTP, write and commit the files, `verify --base` passes (US6/AC1, AC2)
- [X] T060 [US6] Make the `image` CI job (T003) start the image with the kit's compose settings and mint through it, checking `verify` and that `ssh-keygen` signs under `read_only` and `cap_drop: [ALL]`, and, read inside the running container, that its core limit is 0 and `/sys/fs/cgroup/memory.swap.max` is `0` (what the kernel enforces, not only what compose asked for), in `.github/workflows/ci.yml` (FR-018)
- [X] T061 [US6] Walk "Moving a service" and "Approving a forbidden rotation" in `docs/operator-guide.md` by hand against the kit, as quickstart part 5; fix every step that is wrong, and automate both walks in `internal/testkit/kit_test.go` (US6/AC3 to AC5, issue #19)
- [X] T062 [US6] Add runbooks to `docs/operator-guide.md`: issuing a token, rotating a token, revoking a token and the emergency stop (F24), replacing the minter's signing key (F34), first setup steps 1, 5 and 7 now that the minter exists; each new command's `--help` names its runbook (FR-028, F80)

**Checkpoint**: the quickstart works end to end; issue #19 can be closed.

---

## Phase 9: Polish and cross-cutting concerns

- [X] T063 [P] Extend `internal/archtest`: `net/http` server code only in `internal/serve`; `crypto/rand` the only randomness in `internal/mint` and `internal/tokens` (no `math/rand`); `ssh-keygen` still only from `internal/sign`; in `internal/archtest/keys_test.go`
- [X] T064 [P] Write `TestServe_SC004_Performance` (1 secret under 1 s, 32 under 5 s, start under 1 s, idle RSS under 50 MB; skipped with `-short`) in `internal/serve/perf_test.go`
- [X] T065 [P] Copy the contracts into `docs/reference/` (`mint-api.md`, `mintmark-config.md`, `token-commands.md`), fold `policy-format-changes.md` into `docs/reference/policy-format.md` and `test-kit.md` into `docs/reference/test-kit.md`, and update `docs/reference/README.md`
- [X] T066 [P] Update `README.md` (quick start with the kit's minter, configuration, token administration and the emergency stop, signing-key pinning, reverse proxy now and native TLS in milestone 5, host advice per N25: the container's no-swap memory limit with `docker run --memory 256m --memory-swap 256m` for plain Docker, no or encrypted host swap otherwise, and that root on the host can read the minter's memory) and `AGENTS.md`'s "Building and testing" for milestone 4
- [X] T067 [P] Add the milestone's lines under *Unreleased* in `CHANGELOG.md`
- [X] T068 Open GitHub issues naming milestone 5 for anything deferred while building (at least: native TLS with reload, per the clarification), and close issues #10 and #19 with links (done: #25 opened for native TLS with reload; #10, #19 and #20 are closed by the milestone pull request, "Closes", so they close when it merges)
- [ ] T069 Finish the milestone (converge: clean, no tasks appended, 2026-12-14; quickstart walked, see its "As walked") (AGENTS.md step 4): `/speckit-converge` and its appended tasks; `/code-review` and `/security-review` on the branch with every confirmed finding fixed by a regression test shown to fail without its fix; prove the new tests bite (step 3), and the deliberately failing draft pull request for CI only with the operator's go-ahead; walk `quickstart.md` by hand against the built binary; then the milestone pull request

---

## Dependencies and execution order

### Phase dependencies

- **Setup (Phase 1)**: none. T004 and T005 need nothing from `serve` but a binary that runs.
- **Foundational (Phase 2)**: after Setup; blocks every story.
- **US5 (Phase 3)**: after Foundational; blocks US4 to US6, because their fixtures carry F86's keys.
- **US4 (Phase 4)**: after US5.
- **US3 (Phase 5)**: after US4 (authentication sits in the server).
- **US1 (Phase 6)**: after US3.
- **US2 (Phase 7)**: after US1 (refusals are tested against a working mint).
- **US6 (Phase 8)**: after US1; T061 after US2.
- **Polish (Phase 9)**: after all stories; T069 last.

### Within each phase

Tests first, failing; then the code; checkpoint with build, vet, test, and CI on the pushed branch
before the operator's review.

### Parallel opportunities

- Phase 1: T002 and T003 alongside T001; T005 after T004.
- Phase 2: `config`, `policy`, `sign` and `mint` are independent; T006, T008, T011, T013, T015
  start together.
- Each story's test tasks marked [P] start together.
- Phase 9: T063 to T067 together.

### Parallel example: Foundational

```text
T006   config grammar tests
T008   policy serial and hash tests
T011   minter signing tests
T013   request grammar tests
T015   generator tests
```

## Implementation strategy

### MVP first

1. Phases 1 and 2.
2. Phase 3 (US5), so every fixture is in its final form.
3. Phases 4, 5, 6 (US4, US3, US1). **Stop and validate**: an authorised `curl` mints a file that
   `mintmark verify` accepts.

### Incremental delivery

4. Phase 7 (US2): every refusal.
5. Phase 8 (US6): the kit's minter, the image, issue #19.
6. Phase 9, then the milestone's pull request.

### Suggested review points for the operator

- After Phase 2: the config grammar, the request validator and the F86 keys (the permanent parts).
- After Phase 4: a minter starting not ready and becoming ready.
- After Phase 6: the first real mint, verified.
- Before merge: the milestone pull request, with the reviews from T069.

### If the task list proves too long

Phase 5 (tokens) is the split point (section 14, research R14). It cannot be deferred past
minting being usable, so a split would only move it into its own feature spec, landing first.
