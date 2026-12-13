---

description: "Tasks for milestone 2: receipt format, mintmark verify and the project's CI"
---

# Tasks: Receipt format, `mintmark verify` and the project's CI

**Input**: Design documents from `specs/001-receipt-verify-ci/`

**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md),
[data-model.md](data-model.md), [contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: Required. The spec asks for them (FR-018 to FR-020) and the constitution makes them
the evidence for every promise (principle IV). Within each phase, write the tests first and see
them fail before the code that makes them pass. Name each test after the requirement it covers,
e.g. `TestVerify_F46_ForbiddenRotationUnderNewPath` (FR-020).

**Organization**: by user story, after shared setup and foundations.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency on an unfinished task)
- **[Story]**: the user story the task serves (US1 to US5)
- Paths are from the repository root, per [plan.md](plan.md)

## Rules that apply to every task

- No private key, encrypted file or receipt is committed. Tests make them at run time with
  `internal/testkit` (research R12).
- No product code (outside `_test.go` and `internal/testkit`) parses a private key or reads a key
  from the environment (invariant 2).
- Messages name files, line numbers, keys and rules, never values (contract secret-file.md,
  "Order of checks").
- `go build ./...`, `go vet ./...` and `go test ./...` pass at the end of every task.

---

## Phase 1: Setup (shared infrastructure)

**Purpose**: the module, CI and dependency updates, so every later commit is built and tested.

- [X] T001 Create `go.mod` as module `github.com/StudlySpud/mintmark` with `toolchain go1.27.5` and the `go` line research R11 explains (now 1.26.0); dependencies (`github.com/getsops/sops/v3 v3.13.3`, `golang.org/x/crypto`) are added by the first task that imports them, since `go mod tidy` drops unused ones; create `cmd/mintmark/main.go` with a `main` that prints usage and exits 2 for an unknown or missing subcommand
- [X] T002 Create `.github/workflows/ci.yml`: on `push` and `pull_request`; `permissions: contents: read`; one job on `ubuntu-24.04` that checks out with `fetch-depth: 0`, sets up Go from `go.mod`, installs the pinned tools with `scripts/install-tools.sh` (sops 3.13.3 checksum-verified, govulncheck v1.11.0 through Go's checksum database; the age binary was dropped in favour of the age Go library; agreed with the operator so CI, contributors and the cloud environment share one source of versions), checks the Go toolchain equals `go.mod`'s, then runs `go build ./...`, `go vet ./...`, `go test -race ./...` and `govulncheck ./...` (`golang.org/x/vuln` v1.11.0); every `uses:` pinned by full commit hash with the version in a comment (FR-021, FR-022, research R11)
- [X] T003 [P] Replace `renovate.json`: keep `config:recommended`; add `helpers:pinGitHubActionDigests`; `automerge: false`; a custom regex manager for the `sops` and `govulncheck` versions in `scripts/install-tools.sh` (sops's SHA-256 sums are re-pinned with `scripts/update-tool-sums.sh`, so CI fails until a person runs it and commits the diff); a package rule grouping `github.com/getsops/sops/v3` with the `sops` command line (FR-023, N10)
- [X] T004 [P] Add `.gitattributes` rules `*.seal -text` and `*.accept -text` beside the existing `*.env.sops` and `*.mint` rules, so the project's own repository models what it asks of integrators (F60)

**Checkpoint**: an empty binary builds and CI runs green on the branch.

---

## Phase 2: Foundational (blocking prerequisites)

**Purpose**: the test kit and the four format packages every story uses. The receipt grammar and
content hash are fixed here, before anything depends on them.

### Test kit

- [X] T005 Implement `internal/testkit/tools.go`: locate `sops`, `ssh-keygen` and `git` on `PATH`, check `sops --version` is 3.13.3, and fail the test (not skip) when one is missing or wrong, naming `scripts/install-tools.sh`
- [X] T006 Implement `internal/testkit/keys.go`: `NewAgeKey(t, pq bool)` makes an identity with `filippo.io/age` (`GenerateHybridIdentity`, or `GenerateX25519Identity` for classic; require `filippo.io/age v1.4.0` in `go.mod`), writes it to a mode-0600 file in `t.TempDir()` for `sops`, and returns the file path and recipient; `NewSigningKey(t)` runs `ssh-keygen -t ed25519 -N ''` and returns the private key path and public key line. Never reads the private key files (research R12)
- [X] T007 Implement `internal/testkit/repo.go`: `NewRepo(t)` makes a temp Git repository with `.sops.yaml` and `.mintmark/allowed_signers` writers (`WriteSopsYAML(rules)`, `WriteAllowedSigners(entries)`), `Commit(msg)`, `Branch(name)`, `Checkout(ref)` and `Mv(from, to)`, all via the `git` command line
- [X] T008 Implement `internal/testkit/sops.go`: `Encrypt(t, repo, path, name, value)` writes `NAME=value` and runs `sops encrypt --input-type dotenv --output-type dotenv --filename-override <path>` against the repo's `.sops.yaml`; `Rekey(t, repo, path, keyFile)` runs `sops updatekeys -y --input-type dotenv` with `SOPS_AGE_KEY_FILE` set for the `sops` process only (research R2). Every value is a fake canary from `testkit.Canary(name)`
- [X] T009 Implement `internal/testkit/receipt.go`: `Mint(t, repo, path, keyPath, fields)` builds a receipt manifest per [contracts/receipt-format.md](contracts/receipt-format.md) with the file's content hash, signs it with `ssh-keygen -Y sign -n mintmark/v1` (or a namespace given for negative tests) and writes `<path>.mint`; field overrides let tests produce every malformed variant
- [X] T010 [P] Implement `internal/testkit/run.go`: `Verify(t, dir, args...)` runs the built `mintmark verify` (built once per test binary with `go build` into a temp dir) and returns exit code, stdout and stderr, and fails the test if any `Canary` value appears in either stream (research R12, N2)

### `internal/sopsfile` (contract: [secret-file.md](contracts/secret-file.md))

- [X] T011 [P] Write tests in `internal/sopsfile/parse_test.go`: every rule in the contract has a passing and a failing case (CR, missing final LF, empty line, comment line, key syntax, duplicate key, each recognised-but-refused `sops_` key with its own message, an unknown `sops_` key, malformed `ENC[...]`, unencrypted value, recipient numbering gap, leading zero, missing half of a pair, duplicate recipient, more than 64 recipients, line over 64 KiB, file over 1 MiB) per `data-model.md` `SecretFile.bytes` and `SecretFile.recipients`
- [X] T012 [P] Write tests in `internal/sopsfile/hash_test.go`: on files made by `testkit.Encrypt`, the hash equals the F16 `grep -vE … | sha256sum` pipeline run as a subprocess (SC-002); `testkit.Rekey` to a different set leaves it unchanged (SC-003, F65); changing a value, `sops_mac`, `sops_lastmodified`, `sops_version` or `sops_unencrypted_suffix` changes it
- [X] T013 [P] Write `internal/sopsfile/keys_test.go`: encrypt with the pinned `sops` under rules using `unencrypted_suffix`, `encrypted_regex`, `mac_only_encrypted` and plain age, and fail if any emitted `sops_` key is outside the three classes of research R3 (FR-007)
- [X] T014 [P] Write `internal/sopsfile/detect_test.go`: dotenv, YAML, JSON, INI and binary files encrypted by the pinned `sops` are detected under any name; plain files, including ones that mention `sops:` without `ENC[AES256_GCM,`, are not (research R9) per `data-model.md` `SecretFile.format`
- [X] T015 Implement `internal/sopsfile/sopsfile.go`: `Detect(bytes) Format`, `Parse(path, bytes) (*File, error)` and `ContentHash` per the contract and research R3, R10; the `File` type carries `data-model.md` `SecretFile.content_lines`, `SecretFile.content_hash`, `SecretFile.variables`, `SecretFile.recipients`, `SecretFile.recipient_set` and `SecretFile.recipient_lines_hash`; errors are typed with a check id (`line-endings` or `parse`) and line number Bounds and format per `data-model.md` `SecretFile.bytes` and `SecretFile.format`, and paths per `data-model.md` `SecretFile.path`.
- [X] T016 Add `internal/sopsfile/fuzz_test.go`: `FuzzParse` never panics, and any input it accepts re-hashes to the same value as the F16 pipeline definition implemented independently in the test

### `internal/recipient`

- [X] T017 [P] Write `internal/recipient/recipient_test.go`: keys from `testkit.NewAgeKey` classify as post-quantum or classic; a plugin-style `age1yubikey1…` string, a malformed Bech32 string and an SSH public key are refused; a 1,960-character post-quantum recipient parses (F29, research R7)
- [X] T018 Implement `internal/recipient/recipient.go`: `Parse(s) (Kind, error)` through SOPS's age package, classifying by Bech32 human-readable part (research R7)

### `internal/receipt` (contract: [receipt-format.md](contracts/receipt-format.md))

- [X] T019 [P] Write `internal/receipt/receipt_test.go`: a valid receipt round-trips (`Emit` then `Parse` gives identical bytes); every field's pattern from the contract has a failing case (`data-model.md` `Receipt.content_sha256`, `Receipt.name`, `Receipt.service`, `Receipt.minted_for`, `Receipt.rotation`, `Receipt.requester`, `Receipt.minted_by`, `Receipt.request_id`, `Receipt.minted_at`, `Receipt.comment`); and each structural failure: unknown, missing, repeated or reordered field, wrong version line, two spaces after a colon, tab, CR, control character, bidi override in `comment`, leading or trailing space in `comment`, missing blank line, armor line not 70 characters, content after the armor, file over 8 KiB
- [X] T020 Implement `internal/receipt/receipt.go`: `Parse(bytes) (*Receipt, error)` returning the manifest bytes and decoded fields, and `Emit(fields) []byte` (the manifest without signature, used by `testkit` now and the minter later) Each field is checked against its rule in `data-model.md` `Receipt.content_sha256`, `Receipt.name`, `Receipt.service`, `Receipt.minted_for`, `Receipt.rotation`, `Receipt.requester`, `Receipt.minted_by`, `Receipt.request_id`, `Receipt.minted_at` and `Receipt.comment`, and the manifest bytes are `data-model.md` `Receipt.manifest`.
- [X] T021 Add `internal/receipt/fuzz_test.go`: `FuzzParse` never panics, and every accepted input re-emits byte-identical

### `internal/sshsig`

- [X] T022 [P] Write `internal/sshsig/allowedsigners_test.go`: parses entries with one or several principals, `namespaces=`, `valid-after=`, `valid-before=`, comments and blank lines; refuses `cert-authority`, unknown options, wildcard principals, non-`ssh-ed25519` keys and malformed lines, naming the line (research R5, `data-model.md` `AllowedSigner.principals`)
- [X] T023 [P] Write `internal/sshsig/verify_test.go`: for signatures made by `ssh-keygen -Y sign`, `Verify` and `ssh-keygen -Y verify -I <principal>` agree on: valid; manifest changed by one byte; wrong namespace; key not listed; principal not listed (F84); `namespaces=` excluding `mintmark/v1`; time outside `valid-after` / `valid-before`, and exactly on each bound (evaluated at the given time, research R5). A `sha256` signature is refused by `Verify` although `ssh-keygen` accepts it: the receipt contract requires `sha512`, and a test records the difference
- [X] T024 Implement `internal/sshsig/allowedsigners.go`: `ParseAllowedSigners(bytes) ([]Signer, error)` per research R5, bounded at 1 MiB (research R10), filling `data-model.md` `AllowedSigner.principals`, `AllowedSigner.public_key`, `AllowedSigner.namespaces`, `AllowedSigner.valid_after` and `AllowedSigner.valid_before`
- [X] T025 Implement `internal/sshsig/sshsig.go`: decode the armored SSHSIG blob (strict armor per the receipt contract), and `Verify(message, sig, namespace, principal, at time.Time, signers) (*Signer, error)` returning the matching entry, on `golang.org/x/crypto/ssh` public keys only (research R4) The decoded blob fills `data-model.md` `Receipt.signature`.

**Checkpoint**: the formats are fixed and tested against the real tools. Review
[contracts/receipt-format.md](contracts/receipt-format.md) and
[contracts/secret-file.md](contracts/secret-file.md) once more before going on: after this point,
changing them means changing these tests.

---

## Phase 3: User Story 1, a forged or altered secret file is refused (Priority: P1) 🎯 MVP

**Goal**: `mintmark verify` without `--base` checks every secret file and receipt in a tree.

**Independent Test**: build test repositories with `testkit`, run the binary, and check every
acceptance scenario of User Story 1 in [spec.md](spec.md) gives the expected exit code and
`FAILED <check>` line.

### Tests for User Story 1

- [X] T026 [P] [US1] Write `internal/sopsrules/sopsrules_test.go`: first matching rule wins; a rule without `path_regex` matches everything; no match is an error naming the path; age recipients come back as a set; a rule naming a PGP or KMS key is refused (research R6)
- [X] T027 [P] [US1] Write `internal/verify/us1_test.go`: one test per User Story 1 acceptance scenario (1 to 10, and 3a) and per edge case that applies without `--base` (receipt with `.seal` beside it, orphan `.mint`, YAML SOPS file without receipt, hand-written `.env.sops` without receipt, unknown receipt version, `rotation: maybe`, path with no `.sops.yaml` rule, plugin recipient, symlinked `.env.sops`), plus FR-014a (`.env` in plaintext fails; a SOPS-encrypted `.env` does not), each asserting exit code and check id
- [X] T028 [P] [US1] Write `internal/verify/cli_test.go`: exit 2 for an unknown flag, a repeated flag, a flag after a path, a missing `.sops.yaml`, a missing `allowed_signers`, an unreadable file (FR-016); `--allowed-signers` overrides the default path (FR-010a); path arguments narrow checks 1 to 6 and 10 but not 9 (research R9)

### Implementation for User Story 1

- [X] T029 [US1] Implement `internal/sopsrules/sopsrules.go`: `Load(sopsYAMLBytes)` writes them to a mode-0700 temp dir and `RecipientsFor(relPath)` calls `config.LoadCreationRuleForFile`, returning the age recipient set (research R6); `Close()` removes the temp dir Implements `data-model.md` `CreationRules`.
- [X] T030 [US1] Implement `internal/verify/tree.go`: list the files Git would commit (`git ls-files --cached --others --exclude-standard`, research R9) without following symlinks, bound file sizes (research R9, R10), and load `data-model.md` `Tree` from the working tree: secret files via `sopsfile`, receipts via `receipt`, `.sops.yaml` via `sopsrules`, trust file bytes Paths are recorded per `data-model.md` `SecretFile.path`.
- [X] T031 [US1] Implement `internal/verify/checks.go`: the checks `env-plaintext`, `line-endings`, `pairing`, `receipt`, `signature` (verify at `minted_at`, principal `minted_by`, F84), `parse`, `content-hash`, `recipients` (with `--allow-classic-recipients`, F66), `names` and `duplicates` (grouped by `data-model.md` `SecretFile.recipient_set`), in the order of [contracts/verify-cli.md](contracts/verify-cli.md), stopping at the first failure with `data-model.md` `Verdict.failure` The `signature` check sets `data-model.md` `Receipt.signer`.
- [X] T032 [US1] Implement `internal/verify/output.go`: the text output of [contracts/verify-cli.md](contracts/verify-cli.md) for success without `--base` (counts, "rotation check skipped", F48) and for failures (`FAILED <check>: <path>` plus explanation and hint; the CRLF hint names the `.gitattributes` fix, F60); with `internal/verify/messages_test.go` asserting SC-004 on every failure path the US1 tests reach: a check id, the path, a non-empty explanation, and the listed hints (the F82 and shallow-clone hints are asserted in US2 and US4 tests)
- [X] T033 [US1] Implement `cmd/mintmark/verify.go` and wire it into `cmd/mintmark/main.go`: flag parsing per [contracts/verify-cli.md](contracts/verify-cli.md) with the standard `flag` package (flags before paths, `--` ends flags, each flag at most once), defaults for `--repo` and `--allowed-signers` (FR-010a), and exit codes 0, 1, 2 (FR-016)

**Checkpoint**: User Story 1 passes on its own: `mintmark verify` is useful in CI without
`--base`.

---

## Phase 4: User Story 2, CI refuses a change that would destroy data or vouch for itself (Priority: P1)

**Goal**: `--base <ref>` reads trust files from the base and enforces rotation protection.

**Independent Test**: build base and change commits with `testkit`, run `verify --base`, and
check each acceptance scenario of User Story 2.

### Tests for User Story 2

- [X] T034 [P] [US2] Write `internal/gitread/gitread_test.go`: resolves a branch, tag and commit ID; refuses a ref starting with `-`; reports a missing commit in a shallow clone with the "fetch the base branch" hint; lists files and reads blobs in one `cat-file --batch` process; finds the previous `.sops.yaml` (research R8)
- [X] T035 [P] [US2] Write `internal/verify/us2_test.go`: one test per User Story 2 acceptance scenario (1 to 6); a forbidden secret replaced under a new file name and under another host's path; two receipts with the same `minted_for` and `name` in the change; a moved-and-changed forbidden secret fails (spec edge case); any change under `.mintmark/` fails `trust-files`, including adding a file there; a `.sops.yaml` change made for a re-key fails too (spec Clarifications, FR-011)

### Implementation for User Story 2

- [X] T036 [US2] Implement `internal/gitread/gitread.go` per research R8: `Open(repoDir, ref)` resolves to a commit with `rev-parse --verify --end-of-options`, then `Files()`, `Read(path)` and `PreviousSopsYAML()`, running `git` without a shell under `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0`, `-c core.fsmonitor=false`
- [X] T037 [US2] Extend `internal/verify/tree.go` to load a `data-model.md` `Tree` from a base commit through `gitread`, and make `--base` take `.sops.yaml` and `allowed_signers` from the base tree (FR-011, F59) The base tree's `.sops.yaml` becomes the `data-model.md` `CreationRules` in use.
- [X] T038 [US2] Implement `internal/verify/compare.go`: the `trust-files` check (`.sops.yaml` and every path under `.mintmark/`, byte comparison with the base), then classify each identity `(minted_for, name)` per the table in `data-model.md` `Change`, failing `rotation` for a forbidden secret given new content (F46), recipient lines rewritten for an unchanged set (`data-model.md` `SecretFile.recipient_lines_hash`, F67), and a duplicate identity in the change
- [X] T039 [US2] Update `internal/verify/output.go`: "rotation check" reported as done with `--base`; the `rotation` failure message of [contracts/verify-cli.md](contracts/verify-cli.md), naming the host, name and base ref

**Checkpoint**: User Stories 1 and 2 work: an integrating repository can run
`mintmark verify --base origin/main` in CI.

---

## Phase 5: User Story 3, a reviewer reads a summary instead of ciphertext (Priority: P2)

**Goal**: the change summary in text and JSON.

**Independent Test**: fixed base/change pairs produce exactly the expected text summary and JSON.

### Tests for User Story 3

- [X] T040 [P] [US3] Write `internal/verify/us3_test.go`: User Story 3 scenarios 1 and 2; ordering (deleted forbidden first, then added, rotated, re-keyed, moved, deleted, each by host then name); "No changes to secret files"; the summary printed before a `rotation` failure and absent before earlier failures
- [X] T041 [P] [US3] Write `internal/verify/json_test.go`: for each outcome (verified, failed, error) the output is one JSON object matching [contracts/verify-cli.md](contracts/verify-cli.md), `format` is `mintmark-verify/v1`, null fields where the contract says, and the verdict equals the text mode's

### Implementation for User Story 3

- [X] T042 [US3] Implement the summary in `internal/verify/output.go` from the `data-model.md` `Change` list, per [contracts/verify-cli.md](contracts/verify-cli.md) text output
- [X] T043 [US3] Implement `internal/verify/json.go` and the `--json` flag in `cmd/mintmark/verify.go` (the flag and the object without `base` and `changes` were built early, in `output.go`, with US1), emitting `data-model.md` `Verdict` per the contract's JSON output (FR-014)

**Checkpoint**: reviewers get a readable summary; tools get JSON.

---

## Phase 6: User Story 4, a re-key and a move are recognised (Priority: P2)

**Goal**: re-keys and moves pass and are reported; same-set rewrites fail; the F82 hint.

**Independent Test**: re-key and move with the pinned `sops` and `git mv`, then run `verify` with
and without `--base`.

### Tests for User Story 4

- [X] T044 [P] [US4] Write `internal/verify/us4_test.go`: User Story 4 scenarios 1 to 6, all with the pinned `sops` (`testkit.Rekey`) and `git mv` (`testkit.Repo.Mv`); a move that is also a re-key is reported once, as moved; the re-key test from N12 ("after `sops updatekeys` with the pinned `sops`, the content hash is unchanged and the verifier passes a `rotation: forbidden` file")

### Implementation for User Story 4

- [X] T045 [US4] Complete `rekeyed` and `moved` classification in `internal/verify/compare.go` with `from_path` and `minted_for` in the output ("moved from …; minted for …", F69, F12)
- [X] T046 [US4] Implement the F82 hint in `internal/verify/checks.go`: when `recipients` fails with `--base` on a file added by the change and its recipient set equals what `gitread.PreviousSopsYAML()` assigns to its path, say the minter has not loaded the new `.sops.yaml`

**Checkpoint**: all verifier stories complete.

---

## Phase 7: User Story 5, every change to Mintmark is built, tested and scanned (Priority: P3)

**Goal**: show that the CI from Phase 1 meets FR-021 to FR-023 and stays that way.

**Independent Test**: the tests below, plus a deliberately failing pull request (quickstart
section 5).

- [X] T047 [P] [US5] Write `internal/archtest/workflows_test.go`: every `uses:` in `.github/workflows/*.yml` is pinned by a 40-character commit hash; every download in `scripts/install-tools.sh` has a pinned SHA-256 check; the workflow runs build, vet, test and `govulncheck` (FR-021, FR-022)
- [X] T048 [P] [US5] Write `internal/archtest/renovate_test.go`: `renovate.json` parses, sets `automerge` false, and groups the SOPS module with the `sops` command line (FR-023)
- [X] T049 [US5] **Ask the operator first**: with their go-ahead, open a draft pull request against the branch with one deliberately failing test in `internal/archtest/ci_canary_test.go`, confirm CI marks it failed, then close it and delete its branch; record the run link in the milestone's pull request description (SC-006). Without the go-ahead, skip it and say so in that description
  - Done 2026-12-13 with the operator's go-ahead: draft pull request #13 from `claude/ci-canary-1797127739`,
    failed at the Test step as intended (https://github.com/StudlySpud/mintmark/actions/runs/49054821318),
    then closed. Deleting its branch was refused from the agent session; the operator deletes it by hand.

---

## Phase 8: Polish and cross-cutting concerns

- [ ] T050 [P] Write `internal/archtest/keys_test.go`: no non-test file under `cmd/` or `internal/` (excluding `internal/testkit`) names an age identity generator or parser (`GenerateHybridIdentity`, `GenerateX25519Identity`, `ParseIdentities`, `ParseHybridIdentity`, `ParseX25519Identity`), `ssh.ParsePrivateKey`, `ssh.ParseRawPrivateKey`, `ParsePrivateKeyWithPassphrase` or `SOPS_AGE_KEY`; and `internal/testkit` is imported only from `_test.go` files (invariant 2, research R12)
- [ ] T050a [P] Write `internal/verify/offline_test.go`: run `testkit.Verify` on the US1 and US2 scenarios with `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` set to an address that refuses connections and `GOPROXY=off`, and assert the verdicts are unchanged (FR-015, F15)
- [ ] T051 [P] Write `internal/verify/leak_test.go`: run every scenario from the US1 to US4 tests in text and JSON mode and assert no `testkit.Canary` value appears in any output (N2, constitution IV); in practice `testkit.Verify` already enforces this, so this test only checks that every scenario went through it
- [ ] T052 [P] Write `internal/verify/scale_test.go`: an ordinary test that builds a 1,000-file repository and runs `verify --base` on it, failing above 10 s (SC-005), skipped under `go test -short`; and a separate `BenchmarkVerify1000` in the same file for measuring. CI runs the full test (not `-short`)
- [ ] T053 [P] Update `README.md`: how to run `mintmark verify` in an integrating repository's CI (`--base`, `fetch-depth: 0`); the hand check from [contracts/receipt-format.md](contracts/receipt-format.md) (FR-017, F16); `sops --input-type dotenv` for `.env.sops` files (research R2); retiring a minter key with `valid-before` versus removing a stolen one (research R5); the `allowed_signers` line with the minter's name as principal (F84)
- [ ] T054 [P] Update `CHANGELOG.md` under *Unreleased*, one line each: `mintmark verify`; the `mintmark/v1` receipt format
- [ ] T054a [P] Create `docs/reference/` from this milestone's contracts as built: `receipt-format.md`, `secret-file.md`, `allowed-signers.md` and `verify.md` (from [contracts/verify-cli.md](contracts/verify-cli.md)), with feature-spec references (FR-, R-) replaced by product spec requirement numbers or removed, and a `docs/reference/README.md` index (product spec sections 13 and 14)
- [ ] T055 Run every step of [quickstart.md](quickstart.md) by hand against the built binary and fix any difference between it and the contracts
- [ ] T056 Run `/speckit-converge` and `/code-review` and `/security-review` on the branch; resolve findings before opening the milestone's pull request

---

## Dependencies and execution order

### Phase dependencies

- **Setup (Phase 1)**: none. Do it first so CI checks everything after.
- **Foundational (Phase 2)**: needs Setup. Blocks every story.
- **US1 (Phase 3)**: needs Foundational.
- **US2 (Phase 4)**: needs US1 (it extends `tree.go`, `checks.go` and `output.go`).
- **US3 (Phase 5)** and **US4 (Phase 6)**: need US2 (both work on the base comparison). Can run
  in parallel with each other: US3 is in `output.go` and `json.go`, US4 in `compare.go` and
  `checks.go`.
- **US5 (Phase 7)**: needs Setup only. Can run any time after Phase 1.
- **Polish (Phase 8)**: needs all stories.

### Within each phase

Tests first, failing; then the implementation; then the checkpoint. Within Foundational, each
package's tests and code pair up (T011 to T016, T017 and T018, T019 to T021, T022 to T025).

### Parallel opportunities

- Phase 1: T003 and T004 alongside T002.
- Phase 2: the four packages are independent of one another once T005 to T010 exist: `sopsfile`,
  `recipient`, `receipt` and `sshsig` can be built in parallel, and all their test-writing tasks
  marked [P] can start together.
- Phase 3: T026, T027, T028 together.
- Phases 5 and 6 together, and Phase 7 at any time.
- Phase 8: T050 to T054 together, including T050a.

### Parallel example: Foundational

```text
T011, T012, T013, T014  sopsfile tests
T017                    recipient tests
T019                    receipt tests
T022, T023              sshsig tests
```

## Implementation strategy

### MVP first

1. Phase 1, Phase 2.
2. Phase 3 (US1). **Stop and validate**: `mintmark verify` refuses every forged or altered file in
   the User Story 1 scenarios. This alone is worth having in an integrating repository's CI.

### Incremental delivery

3. Phase 4 (US2): rotation protection and trust files. Now it is the CI check the product spec
   describes.
4. Phases 5 and 6 (US3, US4): summary, JSON, re-keys and moves.
5. Phase 7, Phase 8, then the milestone's pull request.

### Suggested review points for the operator

- After Phase 2: the format packages and their tests (the permanent part).
- After Phase 4: a real `verify --base` run on a test repository.
- Before merge: the milestone pull request, with the reviews from T056.
