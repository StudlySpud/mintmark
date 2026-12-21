# Research: Independent review fixes

Every finding was reproduced on `78b2550` with temporary tests outside the repository.

## R1. One path rule

**Decision**: A new package, `internal/repopath`, holds the rule: valid UTF-8, 1 to 4096 bytes, no
control character, not absolute, no empty, `.` or `..` segment. The ledger and approvals use it. The
stricter rules of the secrets index and the mint client stay.

**Rationale**: The defect is two rules disagreeing. `verify` accepts these paths, so what records
them must too. Widening also makes ledgers already broken this way readable, so no repair tool is
needed. 4096 matches the index's limit; the ledger's 1024 and the 512 for hand acceptances and
approvals are the same defect by length.

**Alternatives considered**: Narrowing `verify` or `seal` to the ledger's rule: breaks repositories
that pass today and does not repair a broken ledger. Checking only when writing: safe, but such a
file could then never deploy.

## R2. Read back before replacing

**Decision**: `ledger.Write` marshals, parses the result, checks it marshals to the same bytes and
equals the entries asked for, and only then replaces the file. Too large is its own message. `render`
also checks every path in scope with `repopath` before the ledger's rules run and before decrypting.

**Rationale**: The writer is the one place both callers (`render`, `ledger accept`) pass through.
Comparing the content matters: JSON encoding silently replaces invalid UTF-8, so the result would
parse but name another file.

**Alternatives considered**: Pruning absent entries: they are what refuse a rollback. A larger limit:
only moves the failure.

## R3. Move collisions

**Decision**: After destinations are known and before confirming, record who claims each destination
and each companion path (`.mint`, `.seal`, `.accept`), and refuse the second claim, naming both
sources. Identical content is refused too. In addition, just before copying a file whose destination
was free when planned, check it is still free, and create it without overwriting.

**Rationale**: The plan check gives the clear message. The last-moment check covers what it cannot
see: on macOS, `Config.yaml` and `config.yaml` can be one file. It runs before the companions are
copied, so the first file's seal survives.

**Alternatives considered**: Comparing names without case: refuses valid moves on Linux.

## R4. Empty scope

**Decision**: When nothing is in scope and the ledger holds no entry (of any status) that this folder
and service cover, exit 2, check `scope`. With `--include` files and no matching minted file, deploy
with a note. `--json` gains `notes`, so the note is not lost there.

**Rationale**: The ledger already distinguishes "never had any" from "had some, now removed", so no
flag is needed. Exit 2 is the documented status for wrong arguments; deploy scripts stop on any
non-zero status. The operator decided that hand-written-only services are a normal use.

**Alternatives considered**: A flag to allow an empty scope, as both reviews suggest: breaks a deploy
when a service's last secret is removed. A flag for hand-written-only services: rejected by the
operator.

**Residual**: a mistyped service with `--include` deploys a partial `.env` with only the note; a
mistyped service the ledger once held deploys an empty one.

## R5. A failed `.env` write

**Decision**: The result carries whether the ledger was saved. Text output prints the absent, retired
and dropped lines, then a closing line that matches what happened. `--json` gains `ledger_saved`. The
order (ledger, then `.env`) stays.

**Rationale**: The order is deliberate: a failure can only cause an extra refusal later, never let a
change past the ledger. Only the reporting was wrong.

## R6. Interrupted move

**Decision**: On an error after the last source is gone, print the two commands (`mintmark index`,
`mintmark verify`) instead of "run move again". When the source does not exist at the start, or holds
no secret file, add the same hint.

**Rationale**: `verify` already detects the state and `index` already repairs it.

**Alternatives considered**: Saved resume state: a new file format for a tiny window with no secret
at risk.

## R7. Sweep (FR-012)

### Files written without checking they can be read back

| Writer | Outcome |
|---|---|
| Host ledger | **Defect**: R1, R2 |
| Approval (`accept`) | **Defect, reproduced**: its path rule refuses spaces, parentheses, `+`, `@` and non-ASCII, so the approval written cannot be read. The closing `verify` reports it, so there is no false success, but the change cannot be approved. Fixed: R1, and parsed before signing |
| Token store | **Defect, reproduced at package level**: 36,000 tokens pass the 8 MiB limit, `Update` succeeds and the store is then unreadable, which stops every mint. Fixed: read back |
| Token usage record | Same cause; only the last-used times are lost. Fixed with the store |
| Secrets index | Same cause, by reading the code: the writer has no size check and the reader stops at 1 MiB (more than 9,500 files). Fixed: read back |
| Deletion approval | No defect: every field is taken from a parsed receipt or checked before signing; the closing `verify` runs |
| Seal, minted-file seal | No defect: the closing `verify` reads it, and failure is reported |
| Operator signers, minter signers (`trust`, `operator-key`) | No defect: adding parses before writing; removing drops whole lines from a parsed file |
| Policy, `.sops.yaml`, signatures | No defect: parsed and checked before signing |
| Policy serial record | No defect: two fields, both from a parsed policy |
| Minted files and receipts (client) | No defect: the answer is parsed and verified before writing |
| Pending re-key copy | No defect: a copy of a file already read under the same limit |
| Audit log | Not read back by Mintmark |

### Plans checked against the disk but not against themselves

| Plan | Outcome |
|---|---|
| `move` destinations | **Defect**: R3 |
| `move` variable names, new indexes | No defect: both are checked across the whole plan |
| `rekey`, `sign`, `seal` | No defect: each file is changed in place; `sign` drops repeats, and `seal` given a file twice writes the same seal twice |
| `mint` | No defect: an answer naming a path twice is refused |
| `accept`, `seal --minted` | One file each |

### Success after doing nothing

| Command | Outcome |
|---|---|
| `render` with nothing in scope | **Defect**: R4 |
| `verify` on a folder with no secret file | Kept: it changes nothing and prints `0 secret files` |
| `seal --all`, `sign --all-seals`, `rekey`, `token revoke --all` with nothing to do | Kept: each says so, and running again is meant to be safe |
| `index` with no index, `move` with no secret file, `ledger accept` with nothing refused, `operator-key remove` of an unknown key | No defect: already refused |

Nothing is left for a separate issue.
