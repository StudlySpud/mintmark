# Implementation Plan: Operator-signed policy, seals, approvals and the operator commands

**Branch**: `claude/gallant-allen-umsls0` | **Date**: 2026-12-13 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/002-operator-signed-policy/spec.md`

## Summary

Milestone 3 brings the operator's half of Mintmark, still without a server. The operator-signed
policy (`.mintmark/policy.yaml`) gets its grammar and the one set of checks that `policy check`,
`sign`, `rekey`, `verify` and later the minter all run. Operator keys, including security keys,
sign the policy, `.sops.yaml`, seals on hand-written files and approvals for forbidden changes,
always through `ssh-keygen`. `verify` learns seals, approvals, check 8 and F59's exception for
signed `.sops.yaml` and policy changes. The operator commands (`seal`, `sign`, `accept`, `edit`,
`rekey`, `move`, `operator-key`, `trust add-operator`) each turn a multi-step `sops`/`ssh-keygen`
procedure into one command that can be run again safely. The local test kit and the first
operator-guide runbooks arrive with it.

The approach, from [research.md](research.md): sign on `ssh-keygen`'s standard input with the key
named, never opened (R1); verify security-key signatures in process, user presence required,
tested without hardware by a test-only helper cross-checked with `ssh-keygen` (R2); one signer
file format in three places (R3); the policy parsed node by node (R4) and checked by one package
(R5); seals and approvals in the receipt's layout (R6); encrypted comments in sealed dotenv files
(R7); non-dotenv metadata read through SOPS's own stores without decrypting (R8); `sops edit` run
on the operator's terminal and never captured (R9); and a pending copy outside the repository so
an interrupted re-key never seals a file it cannot show is unchanged (R10).

## Technical Context

**Language/Version**: Go 1.27.5 (`toolchain` in `go.mod`), unchanged.

**Primary Dependencies**: unchanged set. `github.com/getsops/sops/v3` v3.13.3 (rule matching,
age recipients, and now its `stores/{yaml,json,ini}` packages for metadata, R8);
`golang.org/x/crypto/ssh` (security-key public keys and signatures, R2); `go.yaml.in/yaml/v3`
(policy node tree, R4; already a direct dependency). No new module.

**External tools at run time**: `ssh-keygen` (signing, by the operator commands), `sops` 3.13.3
(`edit`, `updatekeys`), `git` (read-only, as in milestone 2). The test kit also uses `age-keygen`
1.4.0, which `scripts/install-tools.sh` now installs, checksum-pinned (R14).

**Storage**: files only. Signer files written atomically (R3); pending re-key copies under
`$XDG_STATE_HOME/mintmark/pending/` (R10); the minter's data directory holds only
`operator_signers` in this milestone.

**Testing**: `go test`, with the pinned `sops`, system `ssh-keygen`, `git`, `ssh-agent`, and
`script` (util-linux) for terminal-driven tests (R9, R15). Throwaway keys at run time; security-key
signatures from the test-only helper (R2). The kit's own test needs `age-keygen`.

**Target Platform**: Linux (operator workstations, CI runners, deploy hosts, the minter's
container). macOS should work for the operator commands; not tested in this milestone.

**Project Type**: command-line tool, one binary (`cmd/mintmark`), nine new subcommands.

**Performance Goals**: `policy check` on 50 hosts under 2 s; `verify` on 1,000 files (half sealed)
with `--base` under 10 s (SC-006). Operator commands are bounded by `sops` and touches.

**Constraints**: invariants 1 to 7; no private key opened by Mintmark (R1, R13); strict input
(N3); no value in any output (N2); no Git writes (section 4.15); no network.

**Scale/Scope**: up to 256 hosts per policy; repositories of thousands of secret files; seals of up
to 1,024 names.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design.*

| Principle | How this plan meets it | Pass |
|---|---|---|
| I. Blind by construction | No command reads, accepts, stores or generates a private key: signing is `ssh-keygen -Y sign -f <named key>` (R1), decrypting and re-keying are `sops` with the environment passed through (R9). `edit`'s plaintext stays in `sops edit`'s own temporary file and on the operator's terminal; Mintmark captures none of it (R9). `seal` and `verify` decrypt nothing. The architecture test gains the age key variables and `MINTMARK_OPERATOR_KEY` outside `internal/sign`; the run-time test watches the operator's private key file for opens (R13). | ✅ |
| II. Trust only from the operator | Operator keys only from operator signer files the operator placed (data directory by `docker exec`, host by hand, repository through a trust-file change); in CI, from the base. Seals and approvals check against operator keys only, receipts against minter keys only, and a key in both is a setup error (R3, FR-015). The F59 exception accepts a changed `.sops.yaml` or policy only with a signature by a **base** operator key; changes to signer files always fail. No command takes a recipient as input (section 4.15). | ✅ |
| III. Reject, never repair | Strict grammars for the policy (node walk, R4), seals, approvals and signer entries; private-key input refused without echo; a broken signer file is never rewritten (R3); `rekey` never seals a file it cannot show unchanged (R10). | ✅ |
| IV. Promises are tested | Every acceptance scenario has a named test (FR-035); signatures cross-checked with `ssh-keygen -Y verify`, security-key ones included (R2); no-value tests on every command path (FR-034); resume and idempotence tests (SC-003); the kit is run by a test. | ✅ |
| V. Focused on one job | No new module. One policy-check package shared with the future minter (R5). SOPS's own stores instead of three new parsers (R8). The kit makes no minted file (spec clarification). | ✅ |
| VI. Product spec is the source of truth | The policy's location and F59's extension, and `rekey` signing the policy, were changed in the product spec first (F38, F14 check 8, F59, F78, revision history). Research R17 found no other gap. | ✅ |

**Post-design re-check (after Phase 1)**: unchanged, all pass. The contracts add no recipient
input, no new trust source and no unsigned path; the pending copies are ciphertext kept outside the
repository and used only to prove a re-key, never to approve a change.

## Project Structure

### Documentation (this feature)

```text
specs/002-operator-signed-policy/
├── spec.md
├── plan.md               # this file
├── research.md           # Phase 0
├── data-model.md         # Phase 1
├── quickstart.md         # Phase 1
├── contracts/
│   ├── policy-format.md
│   ├── seal-format.md
│   ├── approval-format.md
│   ├── operator-signers.md
│   ├── operator-commands.md
│   ├── verify-cli.md
│   └── test-kit.md
├── checklists/requirements.md
└── tasks.md              # Phase 2, /speckit-tasks
```

### Source Code (repository root)

```text
cmd/mintmark/
└── main.go, verify.go, …     # subcommand dispatch; one file per new command's flag parsing
internal/
├── policy/                   # NEW: policy grammar (node walk), checks 1–8, findings
├── manifest/                 # NEW: the shared manifest/empty line/signature layout (receipt, seal, approval)
├── seal/                     # NEW: seal grammar, parse and emit
├── approval/                 # NEW: approval grammar, parse and emit
├── sign/                     # NEW: the one place that runs `ssh-keygen -Y sign`; reads MINTMARK_OPERATOR_KEY
├── sopsrun/                  # NEW: the one place that runs `sops edit` / `sops updatekeys`
├── signers/                  # NEW: reading and atomically editing operator signer files; fingerprints
├── operator/                 # NEW: seal, sign, accept, edit, rekey, move: plans, prompts, resume (R10, R15)
├── receipt/                  # moves its layout code into manifest/; grammar unchanged
├── sshsig/                   # + security-key types and user presence (R2); per-format key types
├── sopsfile/                 # + encrypted comments in sealed dotenv (R7); non-dotenv metadata via SOPS stores (R8)
├── sopsrules/                # unchanged
├── recipient/                # unchanged
├── gitread/                  # unchanged
├── verify/                   # + operator signers, check 8, F59 exception, seals, approvals, --signed-by, summary
├── testkit/                  # + operator keys, ssh-agent, security-key signing helper, seals, approvals, pty runs
└── archtest/                 # + key variable and tool-execution rules (R13)
examples/local/
└── setup.sh                  # the local test kit (contracts/test-kit.md)
scripts/install-tools.sh      # + age 1.4.0, checksum-pinned (R14)
docs/operator-guide.md        # NEW: runbooks (FR-031)
docs/reference/               # + policy, seal, approval, operator signers, operator commands; verify updated
```

**Structure Decision**: one module, one binary, everything but `main` under `internal/`, one
format per package as in milestone 2. The two packages that start external tools for writing
(`sign`, `sopsrun`) are the only ones allowed to, so the architecture test can hold the line on
invariant 2. `operator` depends on the format packages and `verify`; nothing depends on
`operator`. `policy` depends only on `sopsrules` and `recipient`, so milestone 4's minter can
import it without the operator commands.

## Phases of work (for /speckit-tasks)

1. **Setup**: `age` in `install-tools.sh` and CI; `script` and `ssh-agent` availability checked by
   a test; `testkit` gains operator keys, the agent, and the security-key helper (with its
   `ssh-keygen` cross-check).
2. **Foundations**: `sshsig` key types and user presence; `manifest` (receipt refactored onto it,
   receipt tests unchanged); `seal`, `approval`, `signers`, `policy` grammar, each against its
   contract with fuzz tests for the three new parsers; `sopsfile` encrypted comments and
   non-dotenv metadata; `sign` and `sopsrun`.
3. **User Story 1**: `policy` checks; `policy check`; `sign` for policy and `.sops.yaml`;
   `operator-key`.
4. **User Story 2**: `verify` seals (all formats); `seal`, `seal --all`.
5. **User Story 3**: operator signers in `verify`, check 8, the F59 exception for `.sops.yaml` and
   the policy, invariant 7's setup error.
6. **User Story 4**: approvals in `verify`; `accept`; summary and JSON.
7. **User Story 5**: `edit`, `rekey` (with policy signing and resume), `move` (with resume).
8. **User Story 6**: `trust add-operator`, `sign --all-seals`, `verify --signed-by`, validity times.
9. **User Story 7**: `examples/local/setup.sh` and its test; operator guide runbooks; `--help`
   names each runbook.
10. **Polish**: architecture test additions and the run-time private-key watch (R13); no-value
    tests on every command path; SC-006 benchmark; reference docs, README, CHANGELOG; the
    milestone's finishing steps (AGENTS.md step 4).

## Risks

| Risk | Mitigation |
|---|---|
| The seal or approval grammar turns out wrong after seals exist in repositories | Contracts reviewed before code; nothing outside test repositories holds a seal until v1; frozen versions (F61) mean a fix is a new version, which is why review is now |
| The security-key test helper agrees with our verifier but not with OpenSSH | Every helper signature is also checked with `ssh-keygen -Y verify`; the quickstart uses a real key when one is to hand |
| `sops edit` behaviour (exit 200, plaintext in errors, the Enter loop) changes in a later SOPS | R9's tests pin each behaviour; a SOPS upgrade must pass them (N10 runbook) |
| An interrupted `rekey` or `move` leaves the repository half done | Every action is idempotent and recomputed from the files; the pending copy (R10) is the only state, and its absence makes the command stop and explain rather than guess |
| Operators sign a broken policy | `sign` runs `policy check` first; CI runs it again through check 8 |
| The milestone is large | Phases follow the user stories, each independently testable; the operator commands (`edit`, `rekey`, `move`) are the natural split if the task list runs long |

## Complexity Tracking

No constitution violations to justify.
