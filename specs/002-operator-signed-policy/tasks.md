---

description: "Tasks for milestone 3: operator-signed policy, seals, approvals and the operator commands"
---

# Tasks: Operator-signed policy, seals, approvals and the operator commands

**Input**: Design documents from `specs/002-operator-signed-policy/`

**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md),
[data-model.md](data-model.md), [contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: Required. The spec asks for them (FR-032 to FR-035) and the constitution makes them the
evidence for every promise (principle IV). Within each phase, write the tests first and see them
fail before the code that makes them pass. Name each test after the requirement it covers, e.g.
`TestVerify_F83_ApprovalFromHashMismatch` (FR-035).

**Organization**: by user story, after shared setup and foundations.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency on an unfinished task)
- **[Story]**: the user story the task serves (US1 to US7)
- Paths are from the repository root, per [plan.md](plan.md)

## Rules that apply to every task

- No private key, encrypted file, receipt, seal or approval is committed. Tests make them at run
  time with `internal/testkit`.
- Product code never opens a private key: signing goes through `internal/sign` (`ssh-keygen`),
  decrypting and re-keying through `internal/sopsrun` (`sops`) (invariant 2, research R1, R9, R13).
- Messages name files, lines, hosts, variable names, recipients and fingerprints, never values
  (N2). Every command test goes through a runner that checks for `testkit.Canary` in all output.
- Parsers reject, never repair (N3); each new grammar is the one in its contract.
- `go build ./...`, `go vet ./...` and `go test ./...` pass at the end of every task.

---

## Phase 1: Setup (shared infrastructure)

**Purpose**: the tools and test helpers every story needs.

- [X] T001 Add age 1.4.0 to `scripts/install-tools.sh`: download `age-v1.4.0-linux-<arch>.tar.gz` from the GitHub release, check it against the pinned SHA-256 sums in research R14, install `age-keygen` (and `age`) into the prefix; a Renovate comment for the version; a note that the sums are pinned by hand after checking the Sigsum proof (research R14)
- [X] T002 [P] Update `renovate.json`'s custom manager so the age version in `scripts/install-tools.sh` is tracked, with no automerge; confirm CI's `scripts/install-tools.sh` step now installs `age-keygen` (`.github/workflows/ci.yml` unchanged otherwise)
- [X] T003 [P] Extend `internal/testkit/tools.go`: also require `ssh-agent`, `script` (util-linux) and, for the kit test only, `age-keygen` 1.4.0 or later; fail (not skip) naming `scripts/install-tools.sh` when one is missing
- [X] T004 Implement `internal/testkit/operator.go`: `NewOperatorKey(t)` (ed25519 via `ssh-keygen`), `NewAgent(t)` starting an `ssh-agent` with the key loaded and returning its environment, and a fingerprint helper; private key files are only ever passed to `ssh-keygen`/`ssh-add` (research R13)
- [X] T005 Implement `internal/testkit/skkey.go`, the test-only security-key helper (research R2): throwaway Ed25519 and P-256 keys, `sk-ssh-ed25519@openssh.com` / `sk-ecdsa-sha2-nistp256@openssh.com` public keys with application `ssh:`, and SSHSIG signatures with chosen flags and counter, in OpenSSH's wire format; with `internal/testkit/skkey_test.go` checking every helper signature with `ssh-keygen -Y verify`, which accepts one without the user-presence flag too (it does not check the flag, research R2)
- [X] T006 [P] Implement `internal/testkit/pty.go`: run a command under a pseudo-terminal with `script -qec`, feeding given answers to prompts and an `EDITOR` script, capturing the transcript for the canary check (research R9, R15)

**Checkpoint**: CI installs age; the security-key helper agrees with `ssh-keygen`.

---

## Phase 2: Foundational (blocking prerequisites)

**Purpose**: the formats, signer files, tool runners and the operator-command scaffolding every
story uses. Seal and approval grammars are fixed here, before anything writes them.

### `internal/sshsig` (contract: [operator-signers.md](contracts/operator-signers.md))

- [X] T007 [P] Write tests in `internal/sshsig/sk_test.go`: signatures by the three operator key types verify and agree with `ssh-keygen -Y verify`; a security-key signature without user presence is refused by Mintmark although `ssh-keygen -Y verify` accepts it (research R2); a receipt-format check still accepts `ssh-ed25519` only; fingerprints equal `ssh-keygen -l` output for each type (data-model.md `Operator key.KeyType`, `Operator key.Fingerprint`)
- [X] T008 Extend `internal/sshsig/sshsig.go` and `allowedsigners.go`: per-format accepted key types (receipts `ssh-ed25519`; operator formats the three F39 types; data-model.md `Operator key.KeyType`), user presence enforced (research R2), `Fingerprint(ssh.PublicKey) string` (data-model.md `Operator key.Fingerprint`); `allowed_signers` entries of the security-key types parse, keeping `valid-after`/`valid-before` (data-model.md `Operator key.ValidAfter`, `Operator key.ValidBefore`) and the comment as written (data-model.md `Operator key.Comment`)

### `internal/manifest`, `internal/seal`, `internal/approval` (contracts: [seal-format.md](contracts/seal-format.md), [approval-format.md](contracts/approval-format.md))

- [X] T009 Create `internal/manifest/manifest.go` with the receipt's layout (manifest, empty line, armored signature, nothing after, LF only, size bound) moved out of `internal/receipt/receipt.go`, which now uses it; every existing receipt test passes unchanged (research R6)
- [X] T010 [P] Write tests in `internal/seal/seal_test.go`: the contract's example parses; every rule of the field table fails its counterexamples (order, repeats, unknown keys, `names` present for non-dotenv and absent for dotenv, unsorted or duplicate names, the name pattern, time format, size bound); emit then parse round-trips; plus `FuzzParse` (data-model.md `Seal.ContentSHA256`, `Seal.Names`, `Seal.SealedAt`)
- [X] T011 Implement `internal/seal/seal.go`: `Parse`, `Emit(fields) []byte` (manifest only, for signing), `WithSignature` (replace only the signature, for re-signing, FR-010), with the field rules of data-model.md `Seal.ContentSHA256`, `Seal.Names`, `Seal.SealedAt`
- [X] T012 [P] Write tests in `internal/approval/approval_test.go`: both identity forms parse; mixing them, any order or repeat error, `from_sha256 == to_sha256`, the `path` rule and the `reason` rule fail; round-trip; `FuzzParse` (data-model.md `Approval.MintedFor`, `Approval.Name`, `Approval.Path`, `Approval.FromSHA256`, `Approval.ToSHA256`, `Approval.Reason`, `Approval.AcceptedAt`)
- [X] T013 Implement `internal/approval/approval.go`: `Parse`, `Emit`, with the field rules of data-model.md `Approval.MintedFor`, `Approval.Name`, `Approval.Path`, `Approval.FromSHA256`, `Approval.ToSHA256`, `Approval.Reason`, `Approval.AcceptedAt`

### `internal/signers` (contract: [operator-signers.md](contracts/operator-signers.md))

- [X] T014 [P] Write tests in `internal/signers/signers_test.go`: add appends the contract's entry form and keeps every other line byte for byte; adding a present key changes nothing; remove by fingerprint; unknown fingerprint fails; a file the parser rejects is never rewritten; private-key input, two keys, options, an unknown type are refused and the input never appears in the error; writes are atomic and keep an existing file's mode (data-model.md `Operator key.Principal`, `Operator key.Namespaces`, `Operator key.KeyType`)
- [X] T015 Implement `internal/signers/signers.go`: `Load(path)`, `Add(path, keyLine, principal)`, `Remove(path, fingerprint)`, `Overlap(minter, operator []sshsig.Signer) []string` (fingerprints in both, invariant 7), atomic write (research R3); entries as data-model.md `Operator key.Principal`, `Operator key.Namespaces`, `Operator key.KeyType`, `Operator key.Comment`

### `internal/policy` grammar (contract: [policy-format.md](contracts/policy-format.md))

- [X] T016 [P] Write tests in `internal/policy/parse_test.go`: section 6.2's example parses with its defaults; anchors, aliases, merge keys, explicit tags, duplicate keys, a second document, CR, unknown keys at every level, wrong types, the `path_template` rules, host-name pattern, list bounds and duplicate recipients each fail naming the line; a 1,960-character recipient is accepted; `FuzzParse` (data-model.md `Policy.PathTemplate`, `Policy.UnencryptedSuffixes`, `Policy.RequireServicePrefix`, `Policy.SopsConfigFile`, `Policy.AllowClassic`, `Policy.OperatorRecipients`, `Policy.OperatorRecipientCheck`, `Policy.Hosts`)
- [X] T017 Implement `internal/policy/parse.go`: `Parse([]byte) (*Policy, error)` by walking the `yaml.Node` tree (research R4), with the rules and defaults of data-model.md `Policy.PathTemplate`, `Policy.UnencryptedSuffixes`, `Policy.RequireServicePrefix`, `Policy.SopsConfigFile`, `Policy.AllowClassic`, `Policy.OperatorRecipients`, `Policy.OperatorRecipientCheck`, `Policy.Hosts`; `SamplePath(host)` (research R5)

### `internal/sopsfile` (research R7, R8)

- [X] T018 [P] Write tests in `internal/sopsfile/sealed_test.go`: a dotenv file written by the pinned `sops edit` with a comment parses in sealed mode and fails in minted mode; a plaintext `#` line fails in both; YAML, JSON, INI and binary SOPS files made by the pinned `sops` yield exactly their age recipients without any key; a non-age key type, key groups or partial-encryption settings in their metadata fail; a format/extension mismatch fails; whole-file hash for non-dotenv
- [X] T019 Implement in `internal/sopsfile/sopsfile.go` and a new `internal/sopsfile/stores.go`: a sealed-dotenv parse mode accepting `#ENC[...]` lines and the hand-written name pattern; `Metadata(path, data)` for non-dotenv formats through SOPS's `stores/{yaml,json,ini}` (no decryption)

### Tool runners (research R1, R9)

- [X] T020 [P] Write tests in `internal/sign/sign_test.go`: signing with a key file, and with a `.pub` and the key in `ssh-agent`, verifies with `ssh-keygen -Y verify` under the given namespace; `MINTMARK_OPERATOR_KEY` is used when `--key` is empty; no key gives a "could not run" error; `ssh-keygen` failure is reported without its input
- [X] T021 Implement `internal/sign/sign.go`: `Sign(ctx, key, namespace string, message []byte) ([]byte, error)` running `ssh-keygen -Y sign -f <key> -n <ns>` with the message on stdin, stderr to the terminal; the only reader of `MINTMARK_OPERATOR_KEY`
- [X] T022 [P] Write tests in `internal/sopsrun/sopsrun_test.go`: `UpdateKeys` re-keys a dotenv file (with `--input-type dotenv`) and a YAML file to a changed `.sops.yaml`; `Edit` under `testkit.pty` returns "changed", "unchanged" (exit 200) and "failed"; the environment reaches `sops` unchanged
- [X] T023 Implement `internal/sopsrun/sopsrun.go`: `Edit(path, format)` with the terminal attached and nothing captured; `UpdateKeys(path, format)` with output captured; format from the file name (research R8, R9)

### Operator command scaffolding

- [X] T024 [P] Write tests in `internal/operator/common_test.go`: policy path resolution (`--policy`, `MINTMARK_POLICY`, default) and its printed line for the workstation commands; `--dry-run` changes nothing; no terminal and no `--yes` refuses before any change; declining exits 1; exit statuses as in research R16
- [X] T025 Implement `internal/operator/common.go` and `internal/operator/plan.go`: repository and policy resolution, the plan type and its printing (data-model.md Plan), confirmation (research R15), the closing `verify` run, exit statuses
- [X] T026 Extend `internal/testkit` with `receipt.go`-style helpers: `WritePolicy`, `SignFile` (policy/`.sops.yaml`), `Seal(file)`, `Approve(...)`, `WriteOperatorSigners`, all signing through `ssh-keygen` (or `skkey` for security-key cases)

### Operator names in seals and approvals (F85, added at the Phase 2 review)

- [X] T026a [P] Write tests: `internal/seal/seal_test.go` and `internal/approval/approval_test.go` for `sealed_by` and `accepted_by` (position, required, the name pattern; data-model.md `Seal.SealedBy`, `Approval.AcceptedBy`); `internal/sshsig` for a principal mismatch with an operator key type naming both names; `internal/signers` for finding an entry's name by public key; `internal/sign` for reading the public key from a `.pub`, a `.pub` beside the key, or `ssh-keygen -y` (FR-018a)
- [X] T026b Implement `sealed_by` in `internal/seal/seal.go` and `accepted_by` in `internal/approval/approval.go` with the rules of data-model.md `Seal.SealedBy` and `Approval.AcceptedBy`; `signers.NameFor(signers, key)` (first principal of the key's entry) and `sign.PublicKey(key)`; the test kit's `SealFields.SealedBy` and `ApprovalFields.AcceptedBy` (default `operator`) (FR-018a, F85)

**Checkpoint**: every new format parses and emits as its contract says; signing and `sops` runs
work in tests; nothing in a story has started.

---

## Phase 3: User Story 1, the operator checks and signs the policy and `.sops.yaml` (Priority: P1) 🎯 MVP

**Goal**: `policy check`, `sign` for the policy and `.sops.yaml`, and `operator-key`.

**Independent test**: good and bad policies for the example hosts give the verdicts of US1's
acceptance scenarios; signatures made by `mintmark sign` verify with `ssh-keygen -Y verify`.

### Tests for User Story 1

- [X] T027 [P] [US1] Write `internal/policy/check_test.go`: each of checks 1 to 8 in the contract, error or warning as listed, naming hosts and recipients; every problem in a policy reported in one run, each with what to do (SC-007); F66, F68 (`error` and `warn`), F74 (identical refused, shared warned), F28 inline mismatch and no-rule (US1 scenarios 3 to 6)
- [X] T028 [P] [US1] Write `cmd/mintmark/policy_test.go`: `mintmark policy check` with no arguments uses `.mintmark/policy.yaml` and prints its path; `--policy` and `MINTMARK_POLICY` (scenario 1a); with operator keys from `--data-dir`, valid, edited-after-signing, untrusted and wrong-namespace signatures (scenario 9); three key types including both security-key types (scenario 10); exit statuses
- [X] T029 [P] [US1] Write `cmd/mintmark/sign_test.go`: `sign .mintmark/policy.yaml .sops.yaml` writes both `.sig` files under the right namespaces only (scenario 7); a failing policy signs nothing and leaves old signatures (scenario 8); an unrecognised file is refused
- [X] T030 [P] [US1] Write `cmd/mintmark/operatorkey_test.go`: add, list, remove on a data directory; private key, malformed and unsupported-type input refused without echo; removing the last key warns (scenario 11, spec edge case)

### Implementation for User Story 1

- [X] T031 [US1] Implement `internal/policy/check.go`: `Check(p *Policy, rules *sopsrules.Rules) Findings` with checks 1 to 8 (research R5; data-model.md `Policy.Hosts`, `Policy.OperatorRecipients`, `Policy.OperatorRecipientCheck`, `Policy.AllowClassic`); no dependency outside `sopsrules` and `recipient`
- [X] T032 [US1] Implement `internal/operator/policycheck.go` and `cmd/mintmark/policy.go`: grammar, checks, and with operator keys the two signatures (FR-005); every finding printed
- [X] T033 [US1] Implement `internal/operator/sign.go` (policy and `.sops.yaml` part) and `cmd/mintmark/sign.go`: recognise files, policy check first, sign through `internal/sign`, print the signer's name and fingerprint (FR-010, FR-018a; data-model.md Signed file states)
- [X] T034 [US1] Implement `cmd/mintmark/operatorkey.go` on `internal/signers` (FR-008)

**Checkpoint**: an operator can write, check and sign a policy and `.sops.yaml`, and trust their key
in a data directory.

---

## Phase 4: User Story 2, a hand-written secret file is sealed, and an unsealed one is refused (Priority: P1)

**Goal**: seals in `verify` for every SOPS format; `mintmark seal` and `seal --all`.

**Independent test**: a test repository with sealed dotenv, YAML and JSON files passes `verify`;
each tampering in US2's scenarios fails with its own message.

### Tests for User Story 2

- [X] T035 [P] [US2] Write `internal/verify/us2seal_test.go`: scenarios 1 to 6: a sealed dotenv file passes; re-keyed dotenv still passes; re-keyed YAML fails until resealed; no receipt or seal fails whatever the format; changed value or names fail; seals by the minter's key, an unknown key or the wrong namespace fail; a `sealed_by` that is not a principal of the signing key's entry fails naming both (F85); encrypted comments accepted; every failure names the file, the check and what to do (SC-007)
- [X] T036 [P] [US2] Write `internal/verify/operatorsigners_test.go`: default `.mintmark/operator_signers`, `--operator-signers`, from the base with `--base`; absent default reports check 8 skipped and fails every seal and approval; a missing file named by the flag is exit 2; a key in both signer files is exit 2 naming it (FR-012, FR-013, FR-015)
- [X] T037 [P] [US2] Write `cmd/mintmark/seal_test.go`: scenarios 7 to 10: `seal --all` seals exactly the unsealed, unminted SOPS files; a minted file is refused; wrong recipients, a plaintext value or a name shared on the host are refused; an already-matching seal is left alone; no value in any output; every seal written verifies by hand with `ssh-keygen -Y verify` and, for dotenv, the F16 hash command (SC-002)

### Implementation for User Story 2

- [X] T038 [US2] Extend `internal/verify/verify.go` and `tree.go`: load operator signers (default, flag, base), the skipped state, the invariant-7 overlap error (data-model.md `Verdict.OperatorCheck`, `Verdict.Counts`)
- [X] T039 [US2] Extend `internal/verify/checks.go`: pairing with `.seal` and `.accept`; seal parsing; seal signatures against operator keys at `sealed_at`, the entry's principals including `sealed_by` (data-model.md `Operator key.ValidAfter`, `Operator key.ValidBefore`, `Seal.SealedAt`, `Seal.SealedBy`); content hash, recipients, names and duplicates for sealed files of every format (FR-016 to FR-018)
- [X] T040 [US2] Implement `internal/operator/seal.go` and `cmd/mintmark/seal.go`: the FR-022 checks, seal emit and sign, `--all` with one confirmation (FR-023)

**Checkpoint**: a real repository with hand-written files can adopt `verify`.

---

## Phase 5: User Story 3, CI checks the operator's signatures and lets a signed re-key or policy change through (Priority: P1)

**Goal**: check 8 and F59's exception for `.sops.yaml` and the policy.

**Independent test**: base/change commit pairs for each of US3's scenarios give the expected
verdicts.

### Tests for User Story 3

- [X] T041 [P] [US3] Write `internal/verify/us3op_test.go`: scenario 1 (check 8 pass and each failure); scenario 2 (signed re-key passes, changed `.sops.yaml` used for check 4, files listed as re-keyed); scenario 3 (unsigned, or signed by a key the change adds); scenario 4 (signer files always fail); scenario 5 (re-signed only); scenario 6 (seal by a key the change adds); every failure names the file, the check and what to do (SC-007)
- [X] T042 [P] [US3] Write `internal/verify/us3policy_test.go`: scenario 5a: a signed policy change passes; unsigned, signed by an added key, or failing `policy check` fails naming the policy; the policy present but unchanged is still checked in check 8; `verify --policy` checks the named file and `MINTMARK_POLICY` is ignored by `verify` (FR-006); policy warnings are printed and do not fail; F82's hint after an exception compares against the base's `.sops.yaml`

### Implementation for User Story 3

- [X] T043 [US3] Implement check 8 in `internal/verify/checks.go`: `.sops.yaml.sig` and the policy's signature against the operator keys in use, at the current time (data-model.md `Operator key.ValidAfter`, `Operator key.ValidBefore`), the policy's checks through `internal/policy`, warnings printed and not failing, each signer's name and fingerprint printed (FR-018a); `--policy` handled, `MINTMARK_POLICY` never read (FR-006, FR-013)
- [X] T044 [US3] Extend `checkTrustFiles` in `internal/verify/compare.go`: the exception for `.sops.yaml`, `.mintmark/policy.yaml` and their `.sig` when signed by a base operator key; the changed `.sops.yaml` used for check 4; signer files always fail (FR-014)
- [X] T045 [US3] Update `internal/verify/output.go` and `json.go`: `operator_check` in text and JSON

**Checkpoint**: the documented re-key flow (section 8, item 11) passes CI.

---

## Phase 6: User Story 4, the operator approves one forbidden change, and only that one (Priority: P2)

**Goal**: approvals in `verify`; `mintmark accept`.

**Independent test**: base/change pairs with a forbidden secret replaced, with each kind of
approval in US4's scenarios.

### Tests for User Story 4

- [X] T046 [P] [US4] Write `internal/verify/us4approval_test.go`: scenarios 2 to 5 and 7: a matching approval passes and is listed first with its reason; missing, or each mismatched field, fails naming it; untrusted or change-added key fails; an `accepted_by` that is not the signing entry's name fails naming both (F85); a stale approval lets nothing through; a sealed-file approval parses and is inert; every failure names the file, the check and what to do (SC-007); JSON fields (data-model.md `Change.Approval`, `Change.Sealed`, `Change.Kind`)
- [X] T047 [P] [US4] Write `cmd/mintmark/accept_test.go`: scenario 1 and 6: the shown identity, hashes and times; reason prompt and `--reason`; refusal when no approval is needed; rollback approval with `from` current and `to` older; the written approval verifies with `ssh-keygen -Y verify`

### Implementation for User Story 4

- [X] T048 [US4] Extend `internal/verify/checks.go`: approval parsing and signatures at `accepted_at`, the entry's principals including `accepted_by` (data-model.md `Approval.AcceptedAt`, `Approval.AcceptedBy`, `Operator key.ValidAfter`, `Operator key.ValidBefore`), pairing (FR-019, FR-021)
- [X] T049 [US4] Extend `checkRotation` in `internal/verify/compare.go`: a forbidden change passes with a matching approval (research R12); sealed-file changes in the summary by path with kind `changed`; ordering (data-model.md `Change.Kind`, `Change.Sealed`, `Change.Approval`)
- [X] T050 [US4] Update `internal/verify/output.go` and `json.go` for approvals and sealed-file changes (contract verify-cli.md, Summary and JSON)
- [X] T051 [US4] Implement `internal/operator/accept.go` and `cmd/mintmark/accept.go` (FR-024)

**Checkpoint**: a deliberate forbidden rotation is one pull request that CI passes.

---

## Phase 7: User Story 5, the operator re-keys, moves and edits with one command each (Priority: P2)

**Goal**: `edit`, `rekey`, `move`, each safe to run again.

**Independent test**: in a test repository made by the test helpers, each command then `verify`
with and without `--base`; each interrupted after its first file and run again.

### Tests for User Story 5

- [X] T052 [P] [US5] Write `cmd/mintmark/edit_test.go` (under `testkit.pty`): scenarios 6 to 8: changed value re-encrypted and resealed; unchanged leaves file and seal byte-identical; new path created and sealed; minted file refused naming `mint --replace`; failed `sops edit` leaves both alone; no terminal refused; the edited value never in output
- [X] T053 [P] [US5] Write `cmd/mintmark/rekey_test.go`: scenarios 1, 2, 2a, 3: the plan's per-host recipients and files; exactly the differing files re-keyed; non-dotenv sealed files resealed; `.sops.yaml` and the policy signed only when stale (FR-026a); second run does nothing; failing policy changes nothing; the F82 reminder and F67 caveat printed
- [X] T054 [P] [US5] Write `cmd/mintmark/move_test.go`: scenarios 4 and 5: a service directory moved with receipts, seals and approvals, re-keyed, `verify --base` reports moves with `minted_for`; name collision, missing destination host and a hand-written `.env.sops` refused with nothing changed
- [X] T055 [P] [US5] Write `internal/operator/resume_test.go`: scenario 10 and research R10: `rekey` and `move` interrupted (an injected failure after the first file) complete on a second run; a stale seal without a pending copy, or whose file differs from the copy beyond recipients, stops the command naming the file; pending copies removed after success (data-model.md Pending re-key copy)

### Implementation for User Story 5

- [X] T056 [US5] Implement `internal/operator/pending.go`: pending copies and the "same except recipients" comparison through SOPS's stores (research R10), placed, filled and removed as data-model.md `Pending re-key copy.Location`, `Pending re-key copy.Content`, `Pending re-key copy.Lifetime`
- [X] T057 [US5] Implement `internal/operator/edit.go` and `cmd/mintmark/edit.go` (F77, FR-025, FR-028)
- [X] T058 [US5] Implement `internal/operator/rekey.go` and `cmd/mintmark/rekey.go` (F78, FR-025 to FR-027, FR-026a)
- [X] T059 [US5] Implement `internal/operator/move.go` and `cmd/mintmark/move.go` (F79, FR-025, FR-026; research R10's copy, re-key, re-seal, remove order)

**Checkpoint**: each operator task in section 4.15 is one command.

---

## Phase 8: User Story 6, the operator adds, replaces and retires operator keys without breaking trust (Priority: P2)

**Goal**: `trust add-operator`, `sign --all-seals`, `verify --signed-by`, validity times.

**Independent test**: a repository signed by key A, re-signed by B, listed, A retired; the verdicts
of US6's scenarios.

### Tests for User Story 6

- [X] T060 [P] [US6] Write `internal/verify/signedby_test.go`: scenario 1 and 2: exactly the policy, `.sops.yaml` and seals by a key; empty after re-signing with B; text and JSON
- [X] T061 [P] [US6] Write `internal/verify/validity_test.go`: scenario 3: `valid-before` on A accepts an earlier seal, refuses a later one, refuses the policy and `.sops.yaml` once past; cross-checked with `ssh-keygen -Y verify -Overify-time` (data-model.md `Operator key.ValidAfter`, `Operator key.ValidBefore`, `Seal.SealedAt`)
- [X] T062 [P] [US6] Write `cmd/mintmark/trust_test.go` and extend `sign_test.go`: scenario 4 (add-operator confirms, adds once, entry restricted to operator namespaces); `sign --all-seals` keeps each seal's manifest byte-identical (scenario 2)
- [X] T063 [P] [US6] Write `internal/operator/lifecycle_test.go`: scenario 6: the documented replacement order against a data directory and a test repository, `policy check --data-dir` passing after every step; scenario 5 lives in T036

### Implementation for User Story 6

- [X] T064 [US6] Implement `cmd/mintmark/trust.go` (`trust add-operator`) on `internal/signers` (FR-011)
- [X] T065 [US6] Extend `internal/operator/sign.go`: seals and `--all-seals`, replacing signatures, and `sealed_by` when the new key's name differs (FR-010, F85)
- [X] T066 [US6] Implement `--signed-by` in `internal/verify/signedby.go` and `cmd/mintmark/verify.go` (FR-029)

**Checkpoint**: a key replacement in the documented order never breaks a signature.

---

## Phase 9: User Story 7, a newcomer runs the whole operator side on one computer (Priority: P3)

**Goal**: the local test kit and the operator guide's runbooks.

**Independent test**: the kit script on a clean temporary directory, then `verify` and
`policy check`; each runbook that needs no minted file followed against it.

- [X] T067 [US7] Write `examples/local/setup.sh` per [contracts/test-kit.md](contracts/test-kit.md): tool checks, marker file, `--fresh`, keys, signer files, `.sops.yaml` and policy signed with `mintmark sign`, one hand-written file per host encrypted with `sops` and sealed with `mintmark seal`, one commit; nothing written outside `<dir>`
- [X] T068 [P] [US7] Write `internal/testkit/kit_test.go`: runs the script in a temporary directory with the built binary; `verify` and `policy check --data-dir` pass; a second run refuses; `--fresh` restarts; nothing outside the directory changed (scenarios 1 and 2)
- [X] T069 [US7] Write `docs/operator-guide.md` with a runbook per FR-031, each in F80's structure (when, needs, commands, what each step does and changes, what to commit, how CI and hosts react, how to tell it worked, what to do if it fails halfway), including the first-setup bootstrap order and both ways to keep the policy (in the repository, or elsewhere with `MINTMARK_POLICY` on the workstation and `--policy` for `verify` in CI); move and forbidden-rotation runbooks marked as walked in milestone 4 (issue #19)
- [X] T070 [US7] Add a runbook line to each new command's `--help` in `cmd/mintmark/` and a test in `cmd/mintmark/help_test.go` that each names an existing heading in `docs/operator-guide.md` (scenario 4, F80)
- [X] T071 [US7] Follow each runbook that needs no minted file against the kit by hand and fix the guide where it is wrong (scenario 3)

**Checkpoint**: someone new can set up the kit and run the operator side end to end.

---

## Phase 10: Polish and cross-cutting concerns

- [X] T072 [P] Extend `internal/archtest/keys_test.go`: no product package names `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE`, `SOPS_AGE_KEY_CMD` or `SOPS_AGE_SSH_PRIVATE_KEY_FILE`; `MINTMARK_OPERATOR_KEY` appears only in `internal/sign`; only `internal/sign` and `internal/sopsrun` start `ssh-keygen` or `sops` for writing (research R13); `internal/policy` imports nothing from `internal/operator` or `internal/verify`
- [X] T073 [P] Write `internal/operator/privatekey_test.go`: runs `seal`, `sign`, `accept`, `edit`, `rekey` and `move` with the operator key in `ssh-agent`, `--key` naming its `.pub`, and an inotify watch on the private key file: zero opens (research R13, SC-004)
- [X] T074 [P] Write `internal/operator/leak_test.go`: every command's success and failure paths from the US1 to US7 tests, text and JSON, contain no `testkit.Canary` value (FR-034, N2)
- [X] T075 [P] Extend `internal/verify/scale_test.go`: 1,000 files, half sealed, with `--base`, under 10 s; and `internal/policy/scale_test.go`: 50 hosts under 2 s (SC-006); both skipped under `-short`
- [X] T076 [P] Extend `internal/verify/offline_test.go` to the seal, approval and check-8 scenarios (F15)
- [X] T077 [P] Copy the contracts into `docs/reference/` as built: `policy-format.md`, `seal-format.md`, `approval-format.md`, `operator-signers.md`, `operator-commands.md`, `test-kit.md`; update `verify.md` and the index; feature-spec references (FR-, R-) replaced by product spec numbers or removed
- [X] T078 [P] Update `README.md`: operator keys and signing, seals and the adoption step, the hand checks for seals, approvals and policy signatures (F16), noting that `ssh-keygen -Y verify` does not check a security key's touch flag and Mintmark does, the local test kit, the two ways to keep the policy (FR-031), a link to the operator guide; update `AGENTS.md`'s Building and testing for `age-keygen`, `ssh-agent` and `script`
- [X] T079 [P] Update `CHANGELOG.md` under *Unreleased*, one line each: the policy format and `policy check`; `sign`; `operator-key`; `trust add-operator`; seals and `seal`; approvals and `accept`; `edit`, `rekey`, `move`; `verify`'s seals, approvals, check 8, signed-file exception and `--signed-by`; the local test kit
- [X] T080 Prove the new tests bite (AGENTS.md step 3): for each guard (user presence, operator-key-only seals, the F59 exception's base-key requirement, approval matching, the resume rule, the no-private-key watch), break the code, see the test fail, restore it; record each in the pull request; with the operator's go-ahead only, show CI failing once on a deliberately failing draft pull request, then close it and delete its branch
- [X] T081 Finish (AGENTS.md step 4): run `/speckit-converge` and implement any tasks it appends; run `/code-review` and `/security-review` on the branch and fix every confirmed finding with a regression test shown to fail without its fix; walk through [quickstart.md](quickstart.md) by hand against the built binary; complete the as-built documentation (T077 to T079) and open GitHub issues for follow-ups that belong to later milestones

---

## Dependencies and execution order

### Phase dependencies

- **Setup (Phase 1)**: none.
- **Foundational (Phase 2)**: needs Setup. Blocks every story.
- **US1 (Phase 3)**: needs Foundational.
- **US2 (Phase 4)**: needs Foundational; independent of US1 except that tests sign with
  `testkit`, not `mintmark sign`.
- **US3 (Phase 5)**: needs US1 (`internal/policy` checks) and US2 (operator signers in `verify`).
- **US4 (Phase 6)**: needs US2 (operator signers in `verify`).
- **US5 (Phase 7)**: needs US1 (policy, signing), US2 (seal) and US3 (verify passes a signed
  re-key).
- **US6 (Phase 8)**: needs US1 and US2; can run alongside US4 and US5.
- **US7 (Phase 9)**: needs US1, US2 and US3 for the kit; the runbooks need US4 to US6 written.
- **Polish (Phase 10)**: needs all stories. T081 is last.

### Within each phase

Tests first, failing; then the implementation; then the checkpoint. In Foundational, each
package's tests and code pair up (T007/T008, T010/T011, T012/T013, T014/T015, T016/T017, T018/T019,
T020/T021, T022/T023, T024/T025).

### Parallel opportunities

- Phase 1: T002, T003 and T006 alongside T001; T005 after T004.
- Phase 2: once T009 exists, `seal`, `approval`, `signers`, `policy`, `sopsfile`, `sign`, `sopsrun`
  are independent; all their test tasks marked [P] start together.
- After Foundational: US1 and US2 in parallel; then US4 and US6 in parallel with US3; US5 after US3.
- Phase 10: T072 to T079 together.

### Parallel example: Foundational

```text
T007          sshsig security-key tests
T010, T012    seal and approval grammar tests
T014          signer file tests
T016          policy grammar tests
T018          sealed dotenv and non-dotenv metadata tests
T020, T022    sign and sopsrun tests
```

## Implementation strategy

### MVP first

1. Phase 1, Phase 2.
2. Phase 3 (US1). **Stop and validate**: an operator can check and sign a policy and
   `.sops.yaml`, and the signatures verify by hand.

### Incremental delivery

3. Phase 4 (US2): seals, so `verify` can be adopted on a real repository.
4. Phase 5 (US3): signed re-keys and policy changes pass CI.
5. Phases 6 and 8 (US4, US6), then Phase 7 (US5): approvals, key lifecycle, the operator commands.
6. Phase 9 (US7), Phase 10, then the milestone's pull request.

### Suggested review points for the operator

- After Phase 2: the seal and approval grammars and the policy grammar (the permanent part).
- After Phase 5: a signed re-key passing `verify --base` on a test repository.
- After Phase 7: `rekey` interrupted and resumed.
- Before merge: the milestone pull request, with the reviews from T081.

### If the task list proves too long

The plan's split point: Phases 7 and 9's operator commands (`edit`, `rekey`, `move`) can become
their own feature spec, as long as US1 to US4 and US6 land first.

---

## Phase 11: Convergence

- [X] T082 Add `--dry-run` to `mintmark edit` (show the file, its recipients and that it would run `sops edit` and seal; run nothing) in `cmd/mintmark/rekeymove.go` and `internal/operator/edit.go`, update `docs/reference/operator-commands.md`, and test `--dry-run` and `--yes` for `edit` and `move` in `cmd/mintmark/edit_test.go` and `cmd/mintmark/move_test.go` per US5/AC9 (partial)
- [X] T083 Write `internal/operator/nogit_test.go`: with a logging `git` first on `PATH`, `seal`, `sign`, `accept`, `edit`, `rekey` and `move` run no Git command that writes (only reads such as `rev-parse`, `ls-files`, `cat-file`) per US5/AC11 (partial)
- [X] T084 Automate the "Adding a host" and "Rebuilding a host" runbooks against the local test kit in `internal/testkit/kit_test.go`, with `verify --base main` passing after each per US7/AC3 and FR-035 (partial)
- [X] T085 Name the file actually read in operator signers parse errors instead of "allowed_signers line N" in `internal/sshsig/allowedsigners.go`, with a test per SC-007 (partial)
- [X] T086 Make `trust add-operator` and `operator-key add` refuse a private key with the same exit status (1, refused) in `cmd/mintmark/trust.go`, with a test, per the operator-commands shared rules (contradicts)
- [X] T087 Re-sign approvals: `mintmark sign --all-approvals` and a named `*.accept` keep every field but `accepted_by`, refuse an approval whose current signature does not verify, in `internal/operator/sign.go` and `internal/approval/approval.go`, with `TestSign_Issue21_AllApprovals` in `cmd/mintmark/sign_test.go`, per F70, F83 and issue #21 (missing)
- [X] T088 Fix the code review findings on T087 and the issue #20 listing: refuse to sign when the signer's own entry would not accept the new signature (validity, namespace) in `internal/operator/sign.go`; skip tracked files deleted from the working tree in `--all-seals`/`--all-approvals`; `trust_changes` is `null` when the trust-file check did not finish, in `internal/verify/verify.go`; with tests in `cmd/mintmark/sign_test.go` and `internal/verify/us3op_test.go`, per F70, F83, F85 and issue #20 (partial)
