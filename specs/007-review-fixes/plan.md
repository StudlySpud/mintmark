# Implementation Plan: Independent review fixes

**Branch**: `007-review-fixes` | **Date**: 2026-12-21 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/007-review-fixes/spec.md`

## Summary

Fix the five reviewed defects and what the sweep for the same mistakes found
([research.md](research.md)). One path rule, in one small package, replaces the ledger's and the
approval's own. Files Mintmark must read again are parsed before they replace the old one. `move`
checks its plan against itself. `render` refuses a scope that is empty and unknown to the ledger, and
reports a failed `.env` write truthfully.

## Technical Context

**Language/Version**: Go, the version and toolchain in `go.mod`

**Primary Dependencies**: none added

**Storage**: files: the host ledger, approvals, the token store and usage record, secrets indexes

**Testing**: `go test`, with `internal/testkit` for throwaway keys, repositories and hosts

**Target Platform**: Linux and macOS

**Project Type**: one command-line binary, which is also the minter's service

**Performance Goals**: none new; the existing render and verify performance tests still pass

**Constraints**: no new flag; ledger, receipt, seal and approval format versions unchanged; no
message holds a secret value

**Scale/Scope**: about eight packages touched, one small package added

## Constitution Check

| Principle | Before design | After design |
|---|---|---|
| I. Blind by construction | Pass: no key or value handling changes | Pass: new messages name files, services and folders only |
| II. Trust comes only from the operator | Pass: no trust source changes | Pass: a wider approval path changes what can be named, not who may sign |
| III. Reject, never repair | Pass: refusals are added | Pass: paths are accepted or refused whole, never altered. The path rule widens to what `verify` already accepts; everything else stays strict |
| IV. Promises are tested | Pass: FR-013 | Pass: each fix has a test seen to fail without it, and leak checks run on the new paths |
| V. Focused on one job | Pass: corrections only | Pass: no flag, command or dependency added |
| VI. As-built documentation | Pass: FR-014 | Pass: the documents to change are listed in [contracts/behaviour.md](contracts/behaviour.md) |

No violations, so no complexity to justify.

## Project Structure

### Documentation (this feature)

```text
specs/007-review-fixes/
├── spec.md
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/behaviour.md
├── bites.md              # each new test seen to fail without its fix
├── checklists/requirements.md
└── tasks.md              # from /speckit-tasks
```

### Source Code (repository root)

```text
internal/repopath/        # new: the one rule for a repository path in a Mintmark file
internal/ledger/file.go   # uses repopath; Write reads back before replacing
internal/approval/        # uses repopath
internal/render/          # empty scope; unrecordable path; what was saved
internal/operator/move.go # plan collisions; last-moment check; interruption messages
internal/operator/accept.go
internal/tokens/store.go  # Update and RecordUsage read back before replacing
internal/index/index.go   # Write reads back before replacing
cmd/mintmark/render.go    # text and JSON output, help
docs/, CHANGELOG.md
```

**Structure Decision**: the existing layout. `internal/repopath` is new because two packages need the
same rule, and two copies drifting apart is the defect being fixed. Tests sit beside the code.

## Order of work

1. `repopath`, the ledger and approvals (stories 1, FR-015): everything else can rely on a ledger that
   stays readable.
2. `move` collisions (story 2).
3. `render` scope (story 3), then its failed-write output (story 4), which touch the same code.
4. Interrupted-move messages (story 5).
5. The token store and the index (FR-016).
6. Documentation as each step lands; then the full tests, `govulncheck` and the quickstart.

The release itself (`v0.1.2`) follows `docs/releasing.md` after merge and is not part of the change.
