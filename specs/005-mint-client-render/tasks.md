---

description: "Tasks for milestone 6: the mint client and the deploy step"
---

# Tasks: the mint client and the deploy step

**Input**: Design documents from `specs/005-mint-client-render/`

**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md),
[data-model.md](data-model.md), [contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: Required. The constitution makes them the evidence for every promise (principle IV)
and the spec's success criteria depend on them. Within each phase, write the tests first and see
them fail before the code that makes them pass. Name each test after the requirement or scenario
it covers, e.g. `TestRender_FR018_ForbiddenChangeRefused`, `TestMint_US1_AC4_PathEscapeRefused`.

**Organization**: by the plan's build order (plan, *Build order*). Phase 1 is foundations (with
US9); then US5 (the index, which the client writes), US1 (the client), US4 (`trust add`), US2
(`render`), US3 (the ledger's rules), US6 (deletion and retirement), US7 (minted-file seals), and
US8 with the finish.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency on an unfinished task)
- **[Story]**: the user story the task serves (US1 to US9, as in [spec.md](spec.md))
- Paths are from the repository root, per [plan.md](plan.md)

## Rules that apply to every task

- No private key, encrypted file, receipt, seal, approval, ledger or token is committed. Tests make
  them at run time with `internal/testkit`.
- No Mintmark code opens, reads or passes a private key: `render` runs `sops`, signing runs
  `ssh-keygen` (invariant 2).
- No value anywhere but the rendered `.env`: not in output, errors, logs, the ledger, the index,
  test output or temporary files (invariant 3, N2). Every test that runs the binary goes through
  `testkit.Run`/`RunEnv`/`Mint`/`Render`, whose leak scans cover every new output.
- Parsers reject, never repair (N3); each grammar is the one in its contract.
- `go build ./...`, `go vet ./...` and `go test ./...` pass at the end of every task.
- Each phase ends at a checkpoint: build, vet and test locally, CI green on the pushed branch, the
  tests shown to bite (AGENTS.md step 3), the idle-memory figure reported (research R15), then a
  stop for the fresh review.

---

## Phase 1: Foundations (and US9)

**Purpose**: the outbound-HTTP package and its rules, used by the client, `trust add` and the
status commands; the memory test split.

- [X] T001 Write archtest cases first: `net/http` allowed only under `internal/serve/` and `internal/client/`; `internal/serve` must not import `internal/client`; `internal/render`, `internal/ledger` and `internal/index` import neither (research R1), in `internal/archtest/keys_test.go`
- [X] T002 [P] [US9] Write tests for the plain-HTTP rule (research R3): https always; loopback http; other http only with `--allow-http` or `MINTMARK_ALLOW_HTTP=1`; any other value of the variable a usage error naming it; the warning on every call, in `internal/client/url_test.go`
- [X] T003 [P] Write tests for `--ca-file`/`MINTMARK_CA_FILE` (added to the system pool, a bad file a usage error) and redirect refusal, with an `httptest` TLS server, in `internal/client/transport_test.go`
- [X] T004 Create `internal/client` with the URL rule, the transport (proxy from environment for the mint client and `trust add`, none for status; CA file; no redirects; bounded response size), and move `FetchReadiness` and its tests there from `internal/serve/status_client.go`, in `internal/client/url.go`, `internal/client/transport.go`, `internal/client/readiness.go`
- [X] T005 [US9] Make `minter-status` and `rekey --server` use the shared rule and gain `--ca-file`, keeping their warning on every call (#31), with tests for `MINTMARK_ALLOW_HTTP=1` and `=yes`, in `cmd/mintmark/status.go`, `cmd/mintmark/rekeymove.go`, `cmd/mintmark/status_test.go`
- [X] T006 [P] Split the idle-memory assertion (research R15): working memory (`RssAnon`) under 25 MB and total (`VmRSS`) under 80 MB, both logged with the code figure; record the measured figures in the phase report, in `internal/serve/perf_test.go`; update the `mem_limit` comment in `examples/local/compose.yaml` if it states 50 MB

**Checkpoint**: archtest enforces the new confinement; status commands honour the variable.
Stop for review.

---

## Phase 2: User Story 5 - the secrets index (Priority: P1)

**Goal**: `mintmark.index` per host secrets folder, kept current by every command that writes
secret files, and checked by `verify` (F81, check 11).

**Independent Test**: mint-like fixtures, `move`, `edit`, `rekey`, and a corrupted index; see
contract [index-format.md](contracts/index-format.md).

### Tests

- [X] T007 [P] [US5] Index format tests: line grammar, sorting, empty file, size limit, nearest-ancestor lookup, nesting refused, content hashes for dotenv (F65) and whole-file for other formats (data-model.md `Secrets index`), plus a fuzz test of the parser, in `internal/index/index_test.go`
- [X] T008 [P] [US5] Check 11 tests in `verify`: missing, extra, stale, unsorted, malformed and nested index each fail with the `mintmark index <folder>` hint; a folder with no index passes, in `internal/verify/index_test.go`
- [X] T009 [P] [US5] Command tests: `mintmark index` with and without folders; `move` updates both hosts' indexes; `edit` updates the hand-written file's line; `rekey` leaves every index byte-for-byte unchanged (US5 AC1-AC4), in `cmd/mintmark/index_test.go` (built: all four there, plus `seal` adding a newly sealed file)

### Implementation

- [X] T010 [US5] Implement `internal/index`: parse, compute from a set of files, write atomically, find a file's index (research R6), in `internal/index/index.go`
- [X] T011 [US5] Add check 11 to `verify` (text and JSON), after check 10, in `internal/verify/checks.go`, `internal/verify/output.go`, `internal/verify/json.go`
- [X] T012 [US5] Add `mintmark index [<folder>...]` with `--help`, and index upkeep to `move`, `edit`, `seal` and `rekey`, in `cmd/mintmark/index.go`, `internal/operator/index.go`, `internal/operator/indexes.go`, `internal/operator/move.go`, `internal/operator/edit.go`, `internal/operator/seal.go`, `internal/operator/rekey.go`

**Checkpoint**: quickstart part 7 works. Stop for review.

---

## Phase 3: User Story 1 - the mint client (Priority: P1)

**Goal**: `mintmark mint` per contract [mint-client.md](contracts/mint-client.md).

**Independent Test**: against `testkit.StartServe`, mint several secrets; `verify` passes; every
mistake is caught locally; every bad response writes nothing.

### Tests

- [X] T013 [P] [US1] Request-building tests: `--secret`, `--comment`, `--rotation` (global and per name, missing, conflicting), section 5.2 rules, token sources (`MINTMARK_TOKEN`, `--token-file`, both, neither, a malformed file never echoed) (US1 AC2, FR-002, FR-007), in `cmd/mintmark/mint_args_test.go`
- [X] T014 [P] [US1] Response-check tests with a fake server (`httptest`): path escape, absolute path, `..`, symlinked parent outside the checkout, wrong host, duplicate paths, receipt fields differing from the request, bad signature with and without `allowed_signers`, wrong recipients against the checkout's `.sops.yaml`, CRLF, oversized body; each exits 3 and writes nothing (US1 AC4, FR-003, FR-004), in `internal/client/mint_test.go`
- [X] T015 [P] [US1] End-to-end tests against `testkit.StartServe`: a three-secret mint with the index created (US1 AC1), `--replace` and its absence (AC3), `--dry-run`, `--json` on success and each failure kind (AC5), plain HTTP refused (AC6), `401` with no token (AC7), `--list-hosts` and `--list-types` with F82's hashes (AC8), exit codes 0 to 4, the leak scan on every run, in `cmd/mintmark/mint_test.go`
- [X] T016 [P] [US1] Interruption test: a failure injected after some temporary files are written leaves only temporary files, removed by the next run; a set left half-renamed fails `verify` (research R5), in `internal/client/write_test.go`

### Implementation

- [X] T016a [US1] Add `testkit.MintClient` (built under this name: `testkit.Mint` already writes receipts by hand; runs `mintmark mint` through `RunEnv` with the leak scan), in `internal/testkit/mint.go`
- [X] T017 [US1] Add `verify`'s in-memory single-file entry point for the client (checks 1 to 6 and 10 on files at their target paths; check 2 only with signers) (research R4), in `internal/verify/single.go`
- [X] T018 [US1] Implement the mint request, the API call and error mapping, the response checks and the all-or-nothing write with index upkeep and creation from `GET /v1/hosts`'s template (research R4 to R6), in `internal/client/mint.go`, `internal/client/write.go`
- [X] T019 [US1] Implement `mintmark mint` (flags, `--list-hosts`, `--list-types`, text and JSON output, exit codes, terminal-safe printing of server text, `--help` complete enough to use alone, F55), in `cmd/mintmark/mint.go`
- [X] T019a [US1] Phase 3 re-review J1 (FR-038): `verify --base` refuses a receipt minted before the one it replaces unless an approval for that rollback is committed, in `internal/verify/compare.go`; tests in `internal/verify/rollback_test.go`; testkit's default `minted_at` advances one second per receipt

**Checkpoint**: quickstart part 1 works. Stop for review.

---

## Phase 4: User Story 4 - pinning the minter's key (Priority: P1)

**Goal**: `mintmark trust add` per contract [trust-add.md](contracts/trust-add.md).

### Tests

- [X] T020 [P] [US4] Tests against `testkit.StartServe` and fake servers: correct `--fingerprint` adds one line with the minter's name as principal (US4 AC1); wrong one refused showing both (AC2); already present, name clash (AC3); no fingerprint and no terminal refused; a terminal `yes` through `testkit.RunPTY`; malformed or inconsistent `/v1/signing-key` answers, a redirect, plain HTTP; `--dry-run`, in `cmd/mintmark/trust_test.go`

### Implementation

- [X] T021 [US4] Implement the strict signing-key fetch in `internal/client/signingkey.go` and `mintmark trust add` (research R13) in `cmd/mintmark/trust.go`

**Checkpoint**: quickstart part 2 works. Stop for review.

---

## Phase 5: User Story 2 - render (Priority: P1)

**Goal**: `mintmark render` per contract [render.md](contracts/render.md), steps 1 to 4 and 6 to
8, with the ledger file, lock and `--init-ledger` recording what is deployed (rules in Phase 6).

### Tests

- [X] T021a [US2] Add `testkit.HostKeys` (throwaway host age key, recipient, pinned files) and `testkit.Render` (runs `mintmark render` with them and `SOPS_AGE_KEY_FILE`, leak-scanning output, ledger and folder; the `.env` is the one file allowed to hold values), in `internal/testkit/render.go`
- [X] T022 [P] [US2] Ledger file tests: the format of [ledger-format.md](contracts/ledger-format.md) (data-model.md `Host ledger.Entry` fields), strict parsing, atomic write with mode 0600, a fuzz test, in `internal/ledger/file_test.go`
- [X] T023 [P] [US2] Lock tests: exclusive, bounded wait with the lock file and PID named, released when the holder process is killed (data-model.md `Host ledger.Lock`), in `internal/ledger/lock_test.go`
- [X] T024 [P] [US2] `sops` decrypt tests: no key, wrong key, output with names differing from the receipt; the error text is filtered and capped (research R12), in `internal/sopsrun/decrypt_test.go`
- [X] T025 [P] [US2] Render tests with `testkit.Render`: a host folder of minted and sealed files renders all variables, 0600, LF (US2 AC1); each verify failure refused with the `.env` unchanged and no temporary file (AC2); an encrypted YAML verified not decrypted (AC3); duplicate names (AC4); `--service` and `--include` scope (AC5); `sops` failure (AC6); missing ledger with and without `--init-ledger` (AC7); two renders at once (AC8); pinned files inside the repository refused; `--out` symlink refused; leak scan of output, ledger and folder, in `cmd/mintmark/render_test.go`
- [X] T026 [P] [US2] Performance test: a host of 80 dotenv secret files renders in under 15 s, the time logged (SC-005), in `internal/render/perf_test.go`

### Implementation

- [X] T027 [US2] Implement `internal/ledger` file format and lock (research R8), in `internal/ledger/file.go`, `internal/ledger/lock.go`
- [X] T028 [US2] Add `verify`'s host mode for `render` (pinned trust only, no base, checks 1 to 6 and 8 to 11 under a folder, parsed receipts and seals returned) (research R7), in `internal/verify/host.go`
- [X] T029 [US2] Add `sops decrypt` with stderr filtering to `internal/sopsrun/sopsrun.go`
- [X] T030 [US2] Implement `internal/render` (steps in [render.md](contracts/render.md), the ledger recording new and unchanged entries and `absent` ones) and `mintmark render` with `--help` naming the deploy runbook, in `internal/render/render.go`, `cmd/mintmark/render.go`

**Checkpoint**: quickstart part 3 works. Stop for review.

---

## Phase 6: User Story 3 - the ledger at the boundary (Priority: P1)

**Goal**: the ledger's refusals and the two ways through (F73, F83, #26).

### Tests

- [X] T031 [P] [US3] Rule tests in-process on ledger and secret fixtures: forbidden change refused (US3 AC1); move then re-mint under a new `minted_for` refused (AC2, #26); forbidden to allowed refused even with an approval (AC3); rollback refused (AC4); a matching approval passes once and not again (AC5); an approval with the wrong identity, hashes or an unpinned key does not pass; a sealed file's rollback; a returning `absent` secret with the same content passes (data-model.md `Host ledger` state transitions); the value rolled away from cannot come back unasked: the ledger keeps the newest `minted_at` ever deployed per secret, and anything not newer than that, other than the current value, needs an approval (phase 4 review I1; add the field to data-model.md `Host ledger`). Same content with a changed rotation, service or minted_for goes through these rules too, never recorded as "unchanged" (phase 5 review I1), in `internal/ledger/rules_test.go`
- [X] T032 [P] [US3] Command tests: `ledger accept` (refuses when nothing was refused, takes the lock, records `by_hand`, consumed once, binds the exact hash) (US3 AC6); `ledger show` text and JSON; `render` reporting "rotated (approved)" and "accepted by hand", in `cmd/mintmark/ledger_test.go`

### Implementation

- [X] T033 [US3] Implement the ledger rules (research R9) in `internal/ledger/rules.go` and wire them into step 5 of `internal/render/render.go`
- [X] T034 [US3] Implement `mintmark ledger accept` and `mintmark ledger show`, `--help` naming the break-glass runbook, in `cmd/mintmark/ledger.go`

**Checkpoint**: quickstart part 4 works. Stop for review.

---

## Phase 7: User Story 6 - deleting a forbidden secret and retiring its name (Priority: P2)

**Goal**: deletion approvals per [deletion-approval.md](contracts/deletion-approval.md) (#27, #12).

### Tests

- [X] T035 [P] [US6] Format tests: grammar, path derived from identity (folder and file name must match the fields), signature namespace `mintmark-delete/v1`, a fuzz test (data-model.md `Deletion approval` fields), in `internal/deletion/deletion_test.go`
- [X] T036 [P] [US6] `verify --base` tests: deleted forbidden secret without approval fails naming `mintmark accept` (US6 AC1); with one passes, listed first with reason (AC2); wrong `minted_for`, `name`, `deleted_sha256`, or a non-base key fails (AC3); a deleted allowed secret needs none; a replacement in the same change is a rotation; an inert `.delete` passes; check 1 on a misplaced or unsigned `.delete`, in `internal/verify/deletion_test.go`
- [X] T037 [P] [US6] `accept` deletion-form tests (plan text says the data becomes unreadable; refuses for an allowed secret; `--reason`; `--dry-run`) and `sign` re-signing `.delete` files, in `cmd/mintmark/accept_test.go`, `cmd/mintmark/sign_test.go`
- [X] T038 [P] [US6] Render retirement tests: a deployed deletion approval retires the entry and a later new value passes (US6 AC4); a ledger that never saw it refuses the reuse with the way out named; deletion without an approval never frees the name (AC5); pruning approvals afterwards changes nothing (AC6); `--service` runs touch only their scope, in `internal/ledger/retire_test.go`, `cmd/mintmark/render_test.go` (built: retirement lives in `internal/render` (`retire`), tested in `cmd/mintmark/ledger_test.go` `TestRender_US6_Retire`; `accept`/`sign` tests both in `accept_test.go`)

### Implementation

- [X] T039 [US6] Implement `internal/deletion` (parse, build, path) and its operator signing (research R10), in `internal/deletion/deletion.go`
- [X] T040 [US6] Add the deletion rule and the Change table kinds to `verify --base` and its summary, in `internal/verify/compare.go`, `internal/verify/output.go`, `internal/verify/json.go`, and `internal/rotation/match.go` where the matching is shared
- [X] T041 [US6] Add the deletion form to `mintmark accept` and `.delete` re-signing to `mintmark sign`, in `internal/operator/accept.go`, `internal/operator/sign.go`
- [X] T042 [US6] Add retirement to the ledger rules and `render` (research R10), in `internal/ledger/rules.go`, `internal/render/render.go`

**Checkpoint**: quickstart part 5 works. Stop for review.

---

## Phase 8: User Story 7 - vouching for a forbidden file after a copied key (Priority: P2)

**Goal**: minted-file seals per [minted-file-seal.md](contracts/minted-file-seal.md) (#28).

### Tests

- [X] T043 [P] [US7] Format tests: grammar, namespace `mintmark-seal-minted/v1`, every field (data-model.md `Minted-file seal` fields), a fuzz test, in `internal/seal/minted_test.go`
- [X] T044 [P] [US7] `seal --minted` tests: shows both hashes and the record hint (US7 AC1); refuses a content mismatch; `--confirm-sha256` wrong or missing without a terminal; terminal prompt through `RunPTY`; removes the `.mint`, writes the `.seal`, index unchanged; a forbidden minted-file seal carries `rotation` into `HostSecret`, so render's forbidden and forbidden-to-allowed ledger rules still refuse (phase 6 review I2), in `cmd/mintmark/seal_test.go`
- [X] T045 [P] [US7] `verify` and `verify --base` tests: reported "vouched" (US7 AC2); identity, rotation or content differing from the replaced receipt fails; a seal by a non-base key fails; later new content refused without an approval and passes with one (AC4); a minter key standing in for an operator key, and the reverse, both fail (invariant 7), in `internal/verify/mintedseal_test.go`
- [X] T046 [P] [US7] Host tests: `render` keeps the ledger entry unchanged and forbidden (US7 AC3); `move`, `rekey` and `sign` handle the new seal, in `cmd/mintmark/render_test.go`, `cmd/mintmark/move_test.go`, `cmd/mintmark/rekey_test.go`, `cmd/mintmark/sign_test.go` (built: T044 and T046 in `cmd/mintmark/sealminted_test.go`, with accept's base reading; `mint --replace` removing a minted-file seal in `internal/client/write_test.go`)

### Implementation

- [X] T047 [US7] Implement the minted-file seal in `internal/seal/minted.go`, and `seal --minted` in `internal/operator/seal.go` and `cmd/mintmark/seal.go` (research R11)
- [X] T048 [US7] Teach `verify` (checks 1, 2, 6, 7, 9, summary), `internal/rotation`, the ledger, `move`, `rekey` and `sign` the new seal, in `internal/verify/checks.go`, `internal/verify/compare.go`, `internal/rotation/match.go`, `internal/ledger/rules.go`, `internal/operator/move.go`, `internal/operator/rekey.go`, `internal/operator/sign.go`

**Checkpoint**: quickstart part 6 works. Stop for review.

---

## Phase 9: User Story 8 - the whole loop, and the finish

**Goal**: the kit's loop (research R14, [test-kit-changes.md](contracts/test-kit-changes.md)),
then the as-built documentation and the milestone's finish.

- [X] T049 [US8] Add a Go test running the kit's loop up to `render`, in `internal/testkit/kit_test.go`
- [X] T050 [US8] Write `examples/local/loop.sh`, `examples/local/loop-compose.yaml` (busybox pinned by digest; prints names only) and `setup.sh --loop`; without Docker stop after `render` and say so
- [X] T051 [US8] Run the loop with `compose up` in CI's `image` job, in `.github/workflows/ci.yml` (keeping the required check names and the `changes` filter rules; archtest's filter check passes)
- [ ] T052 [P] Extend the leak tests to every new output: `mint` (all exit paths and `--json`), `render`, `ledger accept`, `ledger show`, `trust add`, `index`, `seal --minted`, `accept`'s deletion form; and the ledger and index files, in `internal/operator/leak_test.go`, `internal/verify/leak_test.go` and a new `internal/render/leak_test.go`
- [ ] T053 [P] Copy the contracts into `docs/reference/`: new `mint-client.md`, `render.md`, `ledger-format.md`, `index-format.md`, `deletion-approval-format.md`; fold `minted-file-seal.md` into `seal-format.md`, `trust-add.md` and `verify-changes.md` into `operator-commands.md` and `verify.md`, `test-kit-changes.md` into `test-kit.md`; update `docs/reference/README.md` and every "milestone 6" placeholder in the reference and in error messages; add `mintmark.index -text`, `*.sops.yaml -text` and `*.sops.json -text` to the repository's own `.gitattributes` and to verify's line-endings hint (`lineEndingsHint` in `internal/verify/checks.go`), matching product spec section 8 (phase 2 review I1/I2); in `verify.md`, say a consumer tells an approved change, an approved deletion and a vouch apart by `changes[].kind`, never by `approval` being non-null (phase 8 review I1)
- [ ] T054 [P] Update `docs/operator-guide.md` (FR-036, FR-037): deploying with `render` (Komodo pre-deploy command and tracked files, a plain shell example, a folder per app); setting up a host (`trust add`, `trust add-operator`, `--init-ledger`); "A deploy was refused" with both ways through; a rebuilt host; backing up `/var/lib/mintmark`; deleting a forbidden secret and retiring a service, when pruning `.mintmark/deleted/` is safe and what a host that missed one does; reusing a moved-away name; "Replacing the minter's signing key" walking `seal --minted` in place of the "no recovery path yet" text; `MINTMARK_ALLOW_HTTP` for every client; in the token section, that the agent's environment variables (`MINTMARK_CA_FILE`, `HTTPS_PROXY`) decide which servers it trusts, so set them in the platform's setup, not where the agent can change them (phase 1 review I2); the memory figure for sizing; run `render` as the same user as Compose, since the `.env` (0600) is owned by whoever runs `render`, and keep `--out` outside the checkout or in `.gitignore`, as `.env*` so the temporary file beside it is ignored too (phase 5 review I3, M2; re-review info); once "A deploy was refused" exists, add `render` and `ledger accept`/`ledger show` to the runbook-heading check in `cmd/mintmark/help_test.go` (`ledger --help` names it now); in "A deploy was refused": `ledger accept` holds the ledger's lock while it asks, so answer the prompt, then deploy (a deploy started meanwhile waits up to 60 s, then fails safely), give it the refused render's `--dir`/`--service`/`--include`, and never put `--init-ledger` in the deploy command; one sentence that re-minting a forbidden secret under a new name is a new secret, so the app's configuration change shows in review (phase 6 review I1, I3); in "Deleting a forbidden secret": merge the deletion and its approval, let every host deploy it, and only then re-mint the same name, since a host that sees the deletion and the new secret in one deploy refuses and needs `ledger accept` (phase 7 review I2); in "Replacing the minter's signing key": run `seal --minted` before the change removing the copied key's `allowed_signers` line is merged (it checks receipts against the keys committed at HEAD; removing the line in the working tree first is fine) (phase 8 review M2)
- [ ] T055 [P] Update `README.md` (the client for agents, the integration section and Komodo walkthrough as built, the loop in the kit; remove milestone 6 placeholders) and `AGENTS.md`'s "Building and testing" for milestone 6 (new packages, `render`'s tools, archtest's new rules)
- [ ] T056 [P] Add the milestone's lines under *Unreleased* in `CHANGELOG.md`
- [ ] T057 Close or update issues: the milestone pull request closes #12, #26, #27, #28, #31 and #33 ("Closes"), with the final memory figure in the PR for #33; open issues naming milestone 7 for anything deferred while building
- [ ] T058 Finish the milestone (AGENTS.md step 4): `/speckit-converge` and its appended tasks; `/code-review` and `/security-review` on the branch with every confirmed finding fixed by a regression test shown to fail without its fix; prove the new tests bite (step 3), and the deliberately failing draft pull request for CI only with the operator's go-ahead; walk `quickstart.md` by hand against the built binary (part 9's `compose up` where Docker is available, else by CI); then the milestone pull request, only with the operator's go-ahead

---

## Dependencies and execution order

### Phase dependencies

- **Phase 1 (foundations, US9)**: none; blocks Phases 3 and 4 (they use `internal/client`).
- **Phase 2 (US5)**: after Phase 1; blocks Phase 3 (the client writes the index) and Phase 5
  (`render` runs check 11).
- **Phase 3 (US1)**: after Phases 1 and 2.
- **Phase 4 (US4)**: after Phase 1.
- **Phase 5 (US2)**: after Phase 2; its tests use minted fixtures and, where convenient, the
  client (Phase 3) and `trust add` (Phase 4).
- **Phase 6 (US3)**: after Phase 5.
- **Phase 7 (US6)**: after Phase 6 (retirement is a ledger rule).
- **Phase 8 (US7)**: after Phase 6 (the ledger treats the seal as minted).
- **Phase 9**: after all; T058 last.

### Within each phase

Tests first, failing; then the code; then the checkpoint and the fresh review.

### Parallel opportunities

- Phase 1: T002, T003, T006 together after T001.
- Each phase's test tasks marked [P] start together.
- Phase 9: T052 to T056 together.

### Parallel example: Phase 5 tests

```text
T022 file_test.go   T023 lock_test.go   T024 decrypt_test.go   T025 render_test.go   T026 perf_test.go
```

## Implementation strategy

### MVP first

1. Phases 1 and 2.
2. Phase 3 (US1). **Stop and validate**: an agent mints with one command, and `verify` passes.

### Incremental delivery

3. Phase 4 (US4): hosts can pin the minter's key.
4. Phase 5 (US2): hosts render.
5. Phase 6 (US3): the boundary refuses forbidden changes and rollbacks.
6. Phase 7 (US6), Phase 8 (US7): deletion, retirement, and recovery after a copied key.
7. Phase 9: the loop, the docs, then the milestone's pull request.

### Suggested review points for the operator

- After each phase: the fresh code and security review, and the memory figure.
- After Phase 6: a refused deploy and both ways through, walked by hand.
- Before merge: the milestone pull request, with the reviews from T058.
