# Implementation Plan: Receipt format, `mintmark verify` and the project's CI

**Branch**: `claude/exciting-cerf-j18a45` | **Date**: 2026-12-12 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/001-receipt-verify-ci/spec.md`

## Summary

Milestone 2 brings Mintmark's first real code: the `mintmark/v1` receipt format, fixed for good,
and `mintmark verify`, which checks a repository's minted secret files against their receipts,
`.sops.yaml` and, with `--base`, the base branch (rotation protection, trust files, change
summary). It works offline on test repositories built at run time, with no server. It also brings
the repository's own CI and Renovate setup.

The approach, from [research.md](research.md): strict parsers for receipts and dotenv SOPS files
written from the contracts; SSH signature verification in Go with public keys only,
cross-checked against `ssh-keygen`; `.sops.yaml` matched by SOPS's own code; the base ref read
through the `git` command line; and tests that drive the real `sops`, `ssh-keygen` and `git`,
with age keys made by the age Go library.

## Technical Context

**Language/Version**: Go 1.27.5 (`toolchain` line in `go.mod`)

**Primary Dependencies**: `github.com/getsops/sops/v3` v3.13.3 (`.sops.yaml` matching, age
recipient parsing); `golang.org/x/crypto/ssh` (public keys, signatures; already required by
SOPS). Standard library for everything else, including the command line (`flag`). No other
modules.

**Storage**: None. Reads files and Git objects. Writes nothing to the repository; its only write
is one private temporary directory for the base's `.sops.yaml`, removed on exit (research R6).

**Testing**: `go test`, with the pinned `sops` 3.13.3 (from `scripts/install-tools.sh`), the system
`ssh-keygen` and `git` on `PATH`. Test repositories built in temporary directories (research R12).

**Target Platform**: Linux (CI runners, deploy hosts). macOS builds should work but are not tested
in this milestone.

**Project Type**: Command-line tool (one binary, `cmd/mintmark`), with `verify` as its first
subcommand.

**Performance Goals**: 1,000 secret files with `--base` in under 10 s on a CI runner (SC-005).

**Constraints**: No network (F15); no private key read, ever (invariant 2); strict input, no
repair (N3); bounds in research R10; output never carries a value (N2).

**Scale/Scope**: Repositories of tens to low thousands of secret files; one Git commit compared.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design.*

| Principle | How this plan meets it | Pass |
|---|---|---|
| I. Blind by construction | `verify` decrypts nothing and reads no private key. Signature **verification** uses public keys only; **signing** stays with `ssh-keygen` (in tests now, in the minter later). An architecture test fails on any private-key parsing identifier in product code (R12). | ✅ |
| II. Trust only from the operator | Minter keys only from `allowed_signers`: the pinned file on hosts, the base ref's copy in CI. `.sops.yaml` from the base with `--base`. Any change to a trust file fails (F59). A receipt signed by a key added in the same change is rejected (test). Operator keys are not used in this milestone, so neither kind can stand in for the other. | ✅ |
| III. Reject, never repair | Strict grammars for receipts and secret files ([contracts/](contracts/)); unknown keys, flags, options and out-of-bounds input fail; no trimming or normalising, CRLF included. | ✅ |
| IV. Promises are tested | Every acceptance scenario has a named test (FR-020); cross-checks against `ssh-keygen` and the F16 hash command; the no-value-in-output test runs on every path even though `verify` never decrypts. | ✅ |
| V. Focused on one job | Only what milestone 2 and the product spec require. Two dependencies, both already decided (decision record 0001). Git read through the `git` command line rather than a library. No CLI framework. | ✅ |
| VI. Product spec is the source of truth | Gaps found while planning were fixed in the product spec first (research R13): host and token name patterns, the comment rule, `requester` recording the token's name (F20 corrected), and `minted_by`
naming the minter, checked against `allowed_signers` (F84). | ✅ |

**Post-design re-check (after Phase 1)**: unchanged, all pass. The contracts add no new trust
source, the change table in [data-model.md](data-model.md) keys rotation by `(minted_for, name)`
as F14 check 7 requires, and nothing in the design reads, accepts or generates a private key.

## Project Structure

### Documentation (this feature)

```text
specs/001-receipt-verify-ci/
├── spec.md
├── plan.md              # this file
├── research.md          # Phase 0
├── data-model.md        # Phase 1
├── quickstart.md        # Phase 1
├── contracts/
│   ├── receipt-format.md
│   ├── secret-file.md
│   └── verify-cli.md
├── checklists/requirements.md
└── tasks.md             # Phase 2, /speckit-tasks
```

### Source Code (repository root)

```text
go.mod                         # module github.com/StudlySpud/mintmark; go + toolchain pinned
cmd/mintmark/
└── main.go                    # subcommand dispatch; `verify` only in this milestone
internal/
├── receipt/                   # receipt grammar: parse, and emit (for tests now, the minter later)
├── sopsfile/                  # SOPS file detection; strict dotenv parsing; content hash; recipients
├── recipient/                 # age recipient parsing and classification (post-quantum, classic, other)
├── sshsig/                    # SSHSIG decoding and verification; allowed_signers parsing
├── sopsrules/                 # .sops.yaml rule matching through SOPS's config package
├── gitread/                   # read-only access to one commit via the git command line
├── verify/                    # tree loading, checks, change classification, verdict, text and JSON output
├── testkit/                   # test-only helpers: keys, sops encrypt/re-key, receipt signing, git repos
└── archtest/                  # tests enforcing invariants on the source itself (no private-key parsing)
.github/workflows/ci.yml       # build, vet, test, govulncheck; actions pinned by commit
renovate.json                  # Go modules, actions, pinned tool versions; SOPS grouped; no automerge
```

**Structure Decision**: One Go module and one binary (N23, constitution V), everything but
`main` under `internal/`. Packages follow the contracts, one format per package, so each parser
can be tested and fuzzed alone. `verify` depends on the others; none depend on `verify`.
`testkit` is imported only from `_test.go` files, and `archtest` checks that.

## Phases of work (for /speckit-tasks)

1. **Setup**: `go.mod` with pinned toolchain and dependencies; CI workflow with pinned tool
   installs and checksums; Renovate config. CI is first so every later commit is checked
   (User Story 5).
2. **Foundations**: `testkit`, `receipt`, `sopsfile`, `recipient`, `sshsig`, each against its
   contract, with fuzz tests for both parsers and the `ssh-keygen` and F16 cross-checks. Fix the
   receipt grammar and hash before anything uses them.
3. **User Story 1**: `sopsrules`, `verify` without `--base`, the CLI, exit codes, text output.
4. **User Story 2**: `gitread`, `--base`, trust files, rotation protection.
5. **User Stories 3 and 4**: change summary, `--json`, re-key and move recognition, F82 hint.
6. **Polish**: architecture test, no-value-in-output test across all paths, SC-005 benchmark,
   README (the F16 hand check, R2's `--input-type dotenv`, R5's advice on retiring a key),
   CHANGELOG entry.

## Risks

| Risk | Mitigation |
|---|---|
| The receipt or hash definition turns out wrong after receipts exist | Fixed only in this milestone, reviewed as contracts before code; cross-checked against `ssh-keygen` and the F16 command; nothing issues receipts until milestone 4 |
| A SOPS upgrade changes metadata keys or rule matching | FR-007's key-list test and R6's use of SOPS's own matcher; Renovate groups the module and command line; N10 runbook |
| In-process SSHSIG verification disagrees with OpenSSH | Every valid and tampered test case is also run through `ssh-keygen -Y verify` |
| SOPS's `audit` `init()` runs in every command | Recorded in R6; minter startup check in milestone 4 |

## Complexity Tracking

No constitution violations to justify.
