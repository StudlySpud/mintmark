# Feature Specification: Independent review fixes

**Feature Branch**: `007-review-fixes`

**Created**: 2026-12-21

**Status**: Draft

**Input**: Two independent reviews of `78b2550` (GPT and DeepSeek) reported the same five defects
in `move`, `render` and the host ledger. All five were reproduced. Fix them before Mintmark goes
into operation, look for the same kinds of mistake elsewhere, and release as `v0.1.2`.

This spec changes behaviour described in [how-it-works](../../docs/how-it-works.md) (*Deploy*,
*Rotation and the host ledger*), [render](../../docs/reference/render.md),
[ledger-format](../../docs/reference/ledger-format.md) and
[operator-commands](../../docs/reference/operator-commands.md) (*`mintmark move`*, *Resuming*).
Those documents are updated in the same change.

## Decisions already made (operator, 2026-12-21)

1. All five findings are fixed in one slice, before Mintmark goes into operation.
2. Hand-written secrets are a normal use. A service that has only hand-written files, added with
   `--include`, deploys without any extra flag. No new flag is added by this slice.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A deploy never locks the host out of its own ledger (Priority: P1)

An operator seals a hand-written file whose name holds a space, a parenthesis or an accented
letter. It passes `verify` and deploys. Every later deploy on that host works too.

**Why this priority**: Today the first deploy succeeds and every later deploy on that host, for
every service, is refused until someone edits the ledger by hand.

**Independent Test**: Deploy a host holding a sealed file named `mail v2.env.sops`, then deploy
again for the same service and for another one.

**Acceptance Scenarios**:

1. **Given** a sealed file whose path `verify` accepts and which holds a space, parentheses, a
   comma, a tilde or a non-ASCII letter, **When** the host renders twice, **Then** both renders
   succeed and the second reports the file as unchanged.
2. **Given** a ledger written by v0.1.1 that v0.1.1 can no longer read because of such a path,
   **When** the host renders with this version, **Then** the ledger is read, its history is intact
   and the render succeeds with no manual repair.
3. **Given** a readable ledger, **When** the next ledger would be one Mintmark could not read back
   (too large, or a path it cannot record exactly), **Then** the command fails, says why, and the
   ledger and the `.env` are byte for byte as they were.
4. **Given** the same condition, **When** the operator runs `ledger accept`, **Then** it fails the
   same way and leaves the ledger as it was.

---

### User Story 2 - A move never loses a secret (Priority: P1)

An operator consolidates services from two hosts onto a third. If two files would land on the same
path, `move` refuses and names both, and nothing has changed.

**Why this priority**: Today one file is overwritten and its source deleted, while `move` and
`verify` both report success. A version that was never committed is lost for good.

**Independent Test**: Put different sealed `config.yaml` files for one service on two hosts and
move both hosts' files to a third.

**Acceptance Scenarios**:

1. **Given** two different sealed files with the same destination path, **When** the operator runs
   `move`, **Then** it refuses before asking for confirmation, names both sources and the shared
   destination, says nothing was moved, and every file in the repository is unchanged.
2. **Given** the same, **When** the operator runs `move --dry-run`, **Then** it refuses in the same
   way instead of showing a plan.
3. **Given** two sources with identical bytes and the same destination, **When** the operator runs
   `move`, **Then** it still refuses.
4. **Given** sources whose destinations all differ, **When** the operator runs `move`, **Then** it
   works as before.

---

### User Story 3 - A mistyped deploy keeps the working configuration (Priority: P1)

Someone mistypes the service or the folder in a deploy command. The deploy stops, and the running
app's `.env` stays as it was.

**Why this priority**: Today the `.env` is emptied and the exit status is success, so a deploy
script goes on to restart the app with no secrets. It is the easiest of the five to trigger.

**Independent Test**: Render a service, then render again to the same output with a misspelled
service, and again with an empty folder.

**Acceptance Scenarios**:

1. **Given** a rendered service `myapp`, **When** `render` runs with `--service myap` and no
   `--include`, **Then** it exits non-zero, names `myap` and the services that do have minted files
   in that folder, and the `.env` and ledger are unchanged.
2. **Given** a rendered `.env`, **When** `render` runs with a `--dir` that holds no dotenv secret
   file and that the ledger has never seen, **Then** it exits non-zero and changes nothing.
3. **Given** a service whose last secret was removed from the repository, **When** the host renders
   that service, **Then** it succeeds as today: the `.env` is written empty and the secret is
   reported as gone and kept in the ledger as absent. The next render succeeds too.
4. **Given** a service that has only hand-written secrets, **When** the host renders it with
   `--service mailer --include mail.env.sops`, **Then** it succeeds, writes those secrets, and notes
   that no minted file belongs to `mailer`, naming the services that do have minted files there.
5. **Given** a new host, **When** the first render, with `--init-ledger`, names a mistyped service,
   **Then** it is refused and no ledger is created.

---

### User Story 4 - A failed deploy tells the truth (Priority: P2)

The `.env` cannot be written (a full disk, a folder without write permission). The operator is told
that the ledger already records this deploy and that the `.env` is the previous one, and what to do.

**Why this priority**: The state is safe, but the output contradicts itself, and an operator who
believes the last line may revert the repository and meet an unexplained rollback refusal.

**Independent Test**: Make the output unwritable, render, read the message, fix the output and
render the same revision.

**Acceptance Scenarios**:

1. **Given** an output that cannot be written, **When** `render` fails after saving the ledger,
   **Then** the text output says the ledger was saved and the `.env` is the previous one, tells the
   operator to fix the output and render the same revision again, and nowhere says the ledger is
   unchanged.
2. **Given** that failure also retired a name, marked an entry absent or dropped a hand acceptance,
   **When** the text output is read, **Then** each of those is reported.
3. **Given** that failure, **When** the output is fixed and the same revision is rendered, **Then**
   it succeeds and writes the `.env`.
4. **Given** a failure before the ledger is saved, **When** the output is read, **Then** it still
   says the previous `.env` and ledger are unchanged, and they are.

---

### User Story 5 - An interrupted move says how to finish (Priority: P3)

A move stops after its last source file is removed but before the secrets index is updated. The
operator is told the commands that finish the job.

**Why this priority**: The window is small, no secret is at risk, and `verify` already names the
repair. Only the instruction is wrong.

**Independent Test**: Interrupt a one-file move after its source is removed and follow the printed
instruction.

**Acceptance Scenarios**:

1. **Given** a move interrupted when no source file is left, **When** the operator follows the
   printed instruction (`mintmark index`, then `mintmark verify`), **Then** `verify` passes.
2. **Given** a move interrupted while source files remain, **When** the operator runs the same move
   again as told, **Then** it finishes as today.
3. **Given** a move killed with no chance to print anything, **When** the operator runs it again and
   the source is gone, **Then** the error mentions that an interrupted move may already have moved
   it, and names the same two commands.

### Edge Cases

- A path that cannot be recorded exactly in the ledger (control characters, or bytes that are not
  valid text) is refused by `render`, naming the file, before anything is decrypted or written.
- Paths that climb out of the repository, are absolute, or hold empty, `.` or `..` parts stay
  refused when a ledger is read.
- One source's destination equals another source's companion file (its receipt, seal or approval):
  refused like any other collision.
- A destination left by an earlier interrupted run of the same move is not a collision.
- A mistyped service that happens to be one the ledger once held is treated as that service with
  its last secret removed: it deploys, as today.
- A rebuilt host starts with an empty ledger. A service that no longer has any secret, but whose deploy
  still runs `render`, is refused there: the host cannot tell it from a typo. The message says to
  remove `render` from that service's deploy if it has no secrets.
- **Accepted residual**: a mistyped `--service` together with `--include` still deploys, writing
  only the included files. The note is the only warning.

## Requirements *(mandatory)*

### Functional Requirements

**Ledger**

- **FR-001**: The ledger MUST accept every clean repository path of a secret file that `verify`
  accepts, including spaces, punctuation and non-ASCII letters.
- **FR-002**: Reading a ledger MUST stay strict in every other respect.
- **FR-003**: Every command that writes the ledger MUST first confirm that Mintmark can read back
  exactly what it is about to write, to the same content. If not, it MUST fail, name the cause, and
  leave the previous ledger and `.env` unchanged.
- **FR-004**: A ledger that would exceed the size limit MUST be refused with a message that says so.
  Entries MUST NOT be pruned to make room: absent entries are what refuse a rollback.

**Move**

- **FR-005**: `move` MUST refuse the whole plan, before confirmation and before any change, when two
  sources, or their companion files, share a destination path, naming both sources and the path.
- **FR-006**: When a move stops with no source file left, its message MUST name `mintmark index` and
  `mintmark verify`, not a second `move`. When the named source does not exist, the error MUST
  mention that possibility. No resume state is saved.

**Render**

- **FR-007**: `render` MUST refuse, changing nothing, when no secret file is in scope and the ledger
  holds no entry, of any status, that the render's folder and service cover.
- **FR-008**: That refusal MUST name the service or folder and, with `--service`, the services that
  have minted files in the folder. It MUST also say what to do when the service really has no secrets.
- **FR-009**: `render` MUST still deploy when no secret file is in scope but the ledger holds an
  entry the render covers.
- **FR-010**: When `--include` files are in scope and no minted file matches `--service`, `render`
  MUST deploy and print a note naming the service and the services that have minted files there.
- **FR-011**: When the `.env` cannot be written after the ledger was saved, the text output MUST say
  what was saved, report the ledger changes, and say to fix the output and render the same revision
  again. The ledger MUST still be written before the `.env`.

**Across the software**

- **FR-012**: The rest of the software MUST be checked for the same three kinds of mistake: a file
  written without confirming it can be read back; a plan checked against the disk but not against
  itself; a command that reports success after doing nothing it was asked to do. Each place checked
  and its outcome MUST be recorded in this feature's research. A defect that can lose data, block
  deploys or report false success is fixed here; anything else becomes an issue.
- **FR-013**: Each fix MUST have a test shown to fail without it. No message added may hold a secret
  value.
- **FR-014**: The reference, `docs/how-it-works.md` (which gives the wrong write order), the
  operator guide, the command help and the changelog MUST describe the new behaviour in the same
  change.

- **FR-015** (found by FR-012): A signed approval MUST accept the same file paths as the ledger, and
  `accept` MUST refuse, before writing, an approval Mintmark could not read back. Today a rollback of
  a sealed file named `mail v2.env.sops` cannot be approved. A command that `render` suggests MUST
  work when pasted into a shell, whatever the file is called.
- **FR-016** (found by FR-012): The token store, its usage record and the secrets index MUST NOT be
  replaced by a version Mintmark could not read back.

### Key Entities

- **Host ledger**: what a host last deployed for each secret, without values. Entries are present,
  absent or retired; absent ones still constrain later deploys.
- **Move plan**: the sources, their companion files and their destinations, checked as a whole.
- **Render scope**: the secret files one render writes, chosen by folder, service and included files.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: All five reproductions from the reviews, and the empty-folder case found while checking
  them, no longer reproduce.
- **SC-002**: For every file name in a test set covering spaces, punctuation and non-ASCII letters,
  two deploys in a row succeed.
- **SC-003**: In every refused or failed case in this spec, the files the message says are unchanged
  are byte for byte identical before and after.
- **SC-004**: A ledger made unreadable by v0.1.1 through a file's path works again with no manual
  step and no lost entry.
- **SC-005**: No deploy command shown in the documentation needs changing, including for services
  with only hand-written secrets.
- **SC-006**: Every place examined under FR-012 is listed with an outcome; none is left open.

## Assumptions

- Mintmark is not yet in operation, so no host needs a migration. Reading v0.1.1 ledgers still
  matters for trial hosts.
- The ledger format stays version 1: only the paths it accepts widen. v0.1.1 cannot read a ledger
  that holds such a path, which is already so today. The same goes for an approval: v0.1.1 refuses one
  for such a path, so CI and hosts are upgraded before one is committed.
- The size limit stays 8 MiB. In the reproduction it took about 23,000 entries to pass it.
- Exact exit statuses and wording are settled in planning, following the existing exit-status table.
- Out of scope: pruning the ledger, a ledger repair command, saved state for `move`, new flags, and
  detecting a mistyped service when included files make the render non-empty.
- The review files in the repository root are input to this work, not part of the change.
