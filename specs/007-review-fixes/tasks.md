---

description: "Tasks for slice 007: independent review fixes"
---

# Tasks: Independent review fixes

**Input**: Design documents from `specs/007-review-fixes/`

**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md),
[data-model.md](data-model.md), [contracts/behaviour.md](contracts/behaviour.md),
[quickstart.md](quickstart.md)

**Tests**: Required for every fix (FR-013, constitution principle IV). Write the test first, see it
fail for the reason named, then fix. Name it after the requirement, such as
`TestMove_FR005_SharedDestination`.

**Organization**: By user story, in priority order. FR-016 belongs to no story and has its own phase.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency on an unfinished task)
- **[Story]**: the user story the task serves (as in [spec.md](spec.md))

## Rules that apply to every task

- Tests make throwaway keys at run time. Runs of the binary go through `internal/testkit`, whose leak
  checks cover every new message.
- Output names no requirement or finding number (`internal/archtest` checks it).
- Messages carry every fact in `contracts/behaviour.md`.
- "Unchanged" in a test means byte for byte, compared before and after.
- Nothing is committed until the operator has reviewed it and says so. The two review files in the
  repository root are never staged.

---

## Phase 1: Setup

- [X] T001 Run `scripts/install-tools.sh` if a pinned tool is missing, then `go build ./...`, `go vet ./...` and `go test -count=1 ./...` on the untouched branch, and note any failure that was there before

---

## Phase 2: Foundational

**Purpose**: The one path rule that the ledger, `render` and approvals share (research R1).

- [X] T002 Write table and fuzz tests for the path rule in `internal/repopath/repopath_test.go`: accepted (space, leading space, parentheses, comma, tilde, `+`, `@`, backslash, non-ASCII, 4096 bytes) and refused (empty, 4097 bytes, absolute, trailing `/`, empty, `.` and `..` segments, control characters, DEL, invalid UTF-8)
- [X] T003 Implement `Check(path string) error` in `internal/repopath/repopath.go`, following `data-model.md` `Repository path.Encoding`, `Repository path.Length` and `Repository path.Shape`; its errors say which rule failed and never echo raw control characters

**Checkpoint**: the rule exists; nothing uses it yet.

---

## Phase 3: User Story 1 - A deploy never locks the host out of its own ledger (P1) 🎯 MVP

**Goal**: Whatever deploys once can deploy again, and an unreadable ledger is never written.

**Independent test**: Deploy a host holding `mail v2.env.sops`, then deploy again for the same and for
another service.

### Tests

- [X] T004 [P] [US1] In `internal/ledger/file_test.go`: a ledger with each path accepted in T002 round-trips, and so does a hand acceptance whose identity is such a path over 512 bytes; the refused ones still fail; `Write` refuses entries that marshal over the size limit, and one whose path is invalid UTF-8, leaving the previous file unchanged and no temporary file
- [X] T005 [P] [US1] In `cmd/mintmark/render_test.go`: for a sealed file named with a space, parentheses, a comma, a tilde and a non-ASCII letter, two renders exit 0, the second says `unchanged`, and a render for another service exits 0; a ledger file holding such a path as v0.1.1 wrote it is read and keeps every entry
- [X] T006 [US1] In `cmd/mintmark/render_test.go`: a sealed file with a control character in its name is refused with exit 2, named, before `sops` runs, with the `.env` and ledger unchanged; so is a render whose next ledger would pass the size limit (a ledger filled to just under it beforehand)
- [X] T007 [P] [US1] In `cmd/mintmark/ledger_test.go`: `ledger accept --yes` on a ledger that the acceptance would push over the size limit exits 2 and leaves it unchanged
- [X] T008 [P] [US1] In `internal/approval/approval_test.go` and `cmd/mintmark/accept_test.go`: an approval parses for each path T002 accepts except one starting with a space; `accept` approves a rollback of `mail v2.env.sops`, `verify --base` passes and the host accepts it; for a path an approval cannot hold, `accept` exits 2 before any signature and writes nothing

- [X] T041 [US1] In `internal/ledger/rules_test.go` and `cmd/mintmark/render_test.go`: the commands in a refusal's hint quote a path with a space or parentheses, and leave a plain one as it is

### Implementation

- [X] T009 [US1] In `internal/ledger/file.go`: check entry paths and hand-acceptance identities with `repopath` (`data-model.md` `Repository path.Encoding`, `Repository path.Length`, `Repository path.Shape`); make `Write` parse what it marshalled, compare it with what was asked for, and only then replace the file (`data-model.md` `Ledger.Size`, `Ledger.Transition`), with its own message when too large
- [X] T010 [US1] In `internal/render/render.go`: check every path in scope with `repopath` after the scope is chosen and before the ledger's rules
- [X] T011 [US1] In `cmd/mintmark/ledger.go`: a refused write, which already exits 2, also says the ledger is unchanged
- [X] T012 [US1] In `internal/approval/approval.go`: replace the path rule with `repopath` plus the leading-space rule (`data-model.md` `Repository path.Encoding`, `Repository path.Length`, `Repository path.Shape`); in `internal/operator/accept.go`: check the path before asking for a reason or a signature, and parse the assembled approval before writing it
- [X] T042 [US1] Quote paths and names for a shell in the commands suggested by `internal/ledger/rules.go` and `internal/render/render.go`, sharing one function with `renderScope` in `cmd/mintmark/render.go`
- [X] T013 [US1] Update `docs/reference/ledger-format.md`, `docs/reference/approval-format.md`, `docs/reference/render.md` (step 5 and `ledger accept`) and `CHANGELOG.md`

**Checkpoint**: story 1 works alone.

---

## Phase 4: User Story 2 - A move never loses a secret (P1)

**Goal**: `move` never overwrites a file it did not put there.

**Independent test**: Move two hosts' different `config.yaml` files for one service to a third host.

### Tests

- [X] T014 [P] [US2] In `cmd/mintmark/move_test.go`: two different sealed files with one destination are refused with exit 1, both sources and the destination named, the whole repository unchanged; the same with `--dry-run` and with identical content; a source whose destination is another's companion path is refused; a move with separate destinations still works
- [X] T015 [P] [US2] In `internal/operator/resume_test.go`: a file that appears at a destination after the plan is made stops the move, with that file, its companions and the source unchanged and the files already moved named, and the message says to clear the destination before running `move` again; a destination left by an interrupted run is still finished

### Implementation

- [X] T016 [US2] In `internal/operator/move.go`: refuse a destination or companion path claimed twice, following `data-model.md` `Move plan.Rule` and using `Move plan.Item`, before the plan is shown
- [X] T017 [US2] In `internal/operator/move.go`: in `moveOne`, when the destination was free in the plan, check it is still free before copying companions, and create the secret file without overwriting
- [X] T018 [US2] Update `docs/reference/operator-commands.md` (`mintmark move`) and `CHANGELOG.md`

**Checkpoint**: stories 1 and 2 work.

---

## Phase 5: User Story 3 - A mistyped deploy keeps the working configuration (P1)

**Goal**: A scope that is empty and unknown to the ledger is refused; hand-written-only services deploy.

**Independent test**: Render a service, then again with it misspelled, and with an empty folder.

### Tests

- [X] T019 [US3] In `cmd/mintmark/render_test.go`: a misspelled `--service` exits 2 naming it and the services with minted files there, and what to do if it has no secrets; and an empty `--dir` and a folder holding only a sealed YAML file exit 2, each leaving the `.env` and ledger unchanged; with `--init-ledger` no ledger is created
- [X] T020 [US3] In `cmd/mintmark/render_test.go`: after a service's last secret is removed, two renders exit 0, write an empty `.env` and keep the entry as absent; the same for a retired entry; a hand-written-only service with `--include` exits 0, writes its values and prints the note, both when other services have minted files there and when none has; `--json` carries the note in `notes`

### Implementation

- [X] T021 [US3] In `internal/render/render.go`: apply the outcomes in `data-model.md` `Render outcome` after the scope is chosen: the refusal (check `scope`) and the note, each listing the folder's services with minted files, sorted
- [X] T022 [US3] In `internal/render/render.go`: give `Result` the JSON field `data-model.md` `Render outcome.notes`
- [X] T023 [US3] Update `docs/reference/render.md` (step 4, exit statuses, output, `--json`), `docs/operator-guide.md` (*If this happens*, *Deploying with render*) and `CHANGELOG.md`

**Checkpoint**: the three P1 stories work.

---

## Phase 6: User Story 4 - A failed deploy tells the truth (P2)

**Goal**: The output matches what was saved.

**Independent test**: Render to an unwritable output, read the message, fix it, render again.

### Tests

- [X] T024 [US4] In `cmd/mintmark/render_test.go`: with an existing output folder and a file name too long for its temporary file (which fails for root too), render exits 2, says the ledger was saved and to render the same revision again, never says it is unchanged, prints the absent, retired and dropped lines, and `--json` has `ledger_saved` true; with the output fixed the same revision exits 0; a failure before the ledger is saved keeps today's closing line and has `ledger_saved` false

### Implementation

- [X] T025 [US4] In `internal/render/render.go`: record `data-model.md` `Render outcome.ledger_saved` once the ledger is written, and correct the comment on `Render` that says nothing is written before the last step
- [X] T026 [US4] In `cmd/mintmark/render.go`: choose the closing line by it, print the ledger changes after a failed `.env` write, and correct the help text
- [X] T027 [US4] Correct the write order in `docs/how-it-works.md` (*Deploy*), and update `docs/reference/render.md` (step 8, output, `--json`), `docs/operator-guide.md` (*If this happens*, *Deploying with render*), the comment in `examples/integration/deploy.sh` that says a refusal writes nothing if it needs it, and `CHANGELOG.md`

---

## Phase 7: User Story 5 - An interrupted move says how to finish (P3)

**Goal**: The printed instruction works.

**Independent test**: Interrupt a one-file move after its source is removed and do what it prints.

### Tests

- [X] T028 [US5] In `internal/operator/resume_test.go`: a one-file move interrupted after its source is removed names `mintmark verify` and `mintmark index` with every index folder the move would have updated or created, and running them makes `verify` pass and the destination index exist; with no index in the repository only `verify` is named; interrupted with sources left, it still says to run `move` again; run again with the source gone, and with a source folder holding no secret file, it exits 2 with the same hint

### Implementation

- [X] T029 [US5] In `internal/operator/move.go`: choose the instruction by whether any source is left, and add the hint to the missing-source and no-secret-file errors, leaving `repoRel`'s message for other commands as it is
- [X] T030 [US5] Update `docs/reference/operator-commands.md` (*Resuming*) and `CHANGELOG.md`

---

## Phase 8: The token store and the secrets index (FR-016)

**Purpose**: The same read-back rule for the other files the sweep found.

- [X] T031 [P] In `internal/tokens/store_test.go`: `Update` and `RecordUsage` past their size limits fail, say so and leave the file unchanged and readable
- [X] T032 [P] In `internal/index/index_test.go`: writing an index over the size limit fails, says so and leaves the previous one unchanged
- [X] T033 In `internal/tokens/store.go`: check the size and parse the marshalled store and usage record before replacing them
- [X] T034 In `internal/index/index.go`: check the size and parse the formatted index in `Write` before replacing it
- [X] T035 Update `docs/reference/token-commands.md`, `docs/reference/index-format.md` and `CHANGELOG.md`

---

## Phase 9: Polish

- [X] T036 For each fix (T009 to T012, T042, T016, T017, T021, T022, T025, T026, T029, T033, T034), undo it alone, see its test fail, restore it, and record the test and the failure in `specs/007-review-fixes/bites.md`
- [X] T037 Read the changed documents against `contracts/behaviour.md` and the built binary's real output, and correct either; check that every `render` command in `docs/`, `examples/` and `skills/` still works unchanged
- [X] T038 Run `go build ./...`, `go vet ./...`, `go test -count=1 ./...` and `govulncheck ./...`, splitting the tests by package into parallel parts
- [X] T039 Walk through `quickstart.md`, all ten steps, with a v0.1.1 build for step 2
- [X] T040 Show the operator the diff and the results, and stop: committing, pushing and releasing wait for their word

---

## Dependencies and order

- T001, then Phase 2, then the stories.
- US1 needs Phase 2. US2, US5 and Phase 8 need neither Phase 2 nor each other, but US2 and US5 both
  change `internal/operator/move.go`, so they run in order.
- US3 and US4 both change `internal/render/render.go`, as US1 does (T010): in order US1, US3, US4.
- Within a phase, tests come before the fix they guard. T033 follows T031; T034 follows T032.
- Phase 9 comes last. `CHANGELOG.md` is shared, so its lines are added one task at a time.

## Parallel examples

- **US1**: T004, T007 and T008 together (different files), T041 after T005; T005 and T006 share a file with each other.
- **US2**: T014 and T015 together.
- **Across**: Phase 8 can run beside any story. US2 can run beside US1.

## Implementation strategy

The three P1 stories are what must land before operation, and US1 is the first increment. All phases
ship together as one change: it is small, and the operator decided on one slice. Stop after Phase 5
if a problem in the design shows up; the remaining phases do not depend on it.
