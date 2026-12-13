# Feature Specification: Receipt format, `mintmark verify` and the project's CI

**Feature Branch**: `claude/exciting-cerf-j18a45`

**Created**: 2026-12-12

**Status**: Draft

**Input**: Milestone 2 of the product spec (`docs/product-spec.md`, section 14). The receipt
format (4.2, including `rotation`, F45) and the verifier (4.3), with CI mode (`--base`, F59) and
rotation protection (F46 to F48), keyed by variable name. Works offline against hand-made test
files. Receipts bind content rather than recipients or location (F12, F65), with strict parsing;
the verifier recognises a re-key (F67) and a move (F69), prints the change summary, and applies
the post-quantum rule (F66). Also the repository's own CI (N10).

**How to read this spec.** The product spec is the source of truth. This spec selects which of
its requirements milestone 2 delivers, fixes the details the product spec leaves to it, and says
how each is shown to work. Where it names a requirement (F14, N12, ...), the product spec's text
applies unchanged and is not repeated here.

## Clarifications

### Session 2026-12-12

- Q: While operator signatures don't exist yet, should CI in milestone 2 fail every `.sops.yaml` change (including a re-key's), or pull the operator signature check for `.sops.yaml` into milestone 2? → A: Fail every `.sops.yaml` change under `--base`; F59's re-key exception arrives with operator keys in milestone 3.
- Q: Where does `verify` find the repository's `allowed_signers` by default? → A: `.mintmark/allowed_signers` at the repository root, overridable with `--allowed-signers <path>`; with `--base`, read from the base ref. The operator signers file joins it as `.mintmark/operator_signers` in milestone 3.
- Q: How does a reviewer tell which minter made a receipt? → A: A signed `minted_by` field, the minter's name set in its configuration, which must be a principal of the `allowed_signers` entry whose key verified the receipt (F84, added to the product spec).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A forged or altered secret file is refused (Priority: P1)

An integrator runs `mintmark verify` over a repository that holds minted secret files and their
receipts. Every file the minter made passes. A secret file that a requester encrypted itself, an
edited file, a receipt signed by an unknown key, or a file whose recipients are wrong fails, with
a message naming the file and the reason.

**Why this priority**: This is the principle in product spec section 3 ("make ciphertext
reviewable"). Without it nothing else in Mintmark has meaning, and it is the check every later
milestone (render, the minter) relies on.

**Independent Test**: Generate throwaway age and signing keys, build a small test repository of
dotenv SOPS files with receipts, run `mintmark verify` with an `allowed_signers` file, and check
that every good tree passes and every counterexample in N12's verifier list fails with its own
message. No server, no network.

**Acceptance Scenarios**:

1. **Given** a repository whose every secret file has a valid receipt, correct recipients and only
   encrypted values, **When** `mintmark verify` runs with the matching `allowed_signers`, **Then**
   it exits successfully and states that the rotation check was skipped (F48).
2. **Given** a SOPS file with no receipt (whatever its name, format or location), **When** verify
   runs, **Then** it fails naming that file (F14 check 1).
3. **Given** a receipt signed by a key not in `allowed_signers`, or under a namespace other than
   `mintmark/v1`, **When** verify runs, **Then** it fails (F14 check 2).
3a. **Given** a receipt whose `minted_by` is not a principal of the `allowed_signers` entry whose
   key signed it, **When** verify runs, **Then** it fails naming the claimed minter and the
   entry's principals (F84).
4. **Given** a minted file with any value, its MAC, the MAC's time or any other non-recipient line
   changed, **When** verify runs, **Then** it fails on the content hash (F14 check 3, F65).
5. **Given** a file with an extra or missing recipient compared with what `.sops.yaml` assigns to
   its path, **When** verify runs, **Then** it fails (F14 check 4).
6. **Given** a file with a classic X25519 recipient, **When** verify runs without
   `--allow-classic-recipients`, **Then** it fails; with the flag, it passes (F66).
7. **Given** a file with a duplicate key, an unknown `sops_` key, a recipient pair with a half
   missing, recipient numbering with a gap, or an unencrypted value, **When** verify runs, **Then**
   it fails as a strict-parsing error (F14 check 5, F65).
8. **Given** a minted file holding a variable other than its receipt's `name`, or more than one
   variable, **When** verify runs, **Then** it fails (F14 check 6).
9. **Given** two dotenv secret files for the same host defining the same variable name, **When**
   verify runs, **Then** it fails naming both files (F14 check 9).
10. **Given** a secret file or receipt with a carriage return, **When** verify runs, **Then** it
    fails with the line-endings hint and the `.gitattributes` fix, not a bare hash mismatch (F14
    check 10, F60).

---

### User Story 2 - CI refuses a change that would destroy data or vouch for itself (Priority: P1)

An integrating repository's CI runs `mintmark verify --base <ref>` on each pull request. Trust
files are read from the base ref. A change that gives a `rotation: forbidden` secret new content
fails, even when the file is renamed or moved; a change to a trust file fails; deleting a
forbidden secret passes but is listed first in the summary.

**Why this priority**: Rotation protection is what stops an honest mistake from making stored
data unreadable, and reading trust files from the base is what stops a change vouching for
itself. Both are milestone 2's reason for being useful in CI before any server exists.

**Independent Test**: Build a test Git repository with a base commit and a change commit for each
case, run `verify --base`, and check each verdict.

**Acceptance Scenarios**:

1. **Given** a base where `MYAPP_DB_KEY` for `app-host-01` is `rotation: forbidden`, **When** the
   change replaces its file with a new valid mint of the same name for the same host, under the
   same or any other path, **Then** verify fails, naming the secret by `minted_for` and `name`
   (F46, F14 check 7).
2. **Given** the same base, **When** the change deletes that secret, **Then** verify passes and the
   summary lists the deletion first, marked as a forbidden secret (F47).
3. **Given** a `rotation: allowed` secret, **When** the change replaces it with a new mint, **Then**
   verify passes and the summary lists it as rotated (F10).
4. **Given** any change to `allowed_signers` or `.sops.yaml`, **When** verify runs with `--base`,
   **Then** it fails with "trust file changed: needs operator review", naming the file (F59).
5. **Given** a change adding a receipt signed by a key that the same change adds to
   `allowed_signers`, **When** verify runs with `--base`, **Then** the receipt is rejected, because
   the signer list comes from the base (F59, N12).
6. **Given** no `--base`, **When** verify runs, **Then** it states that the rotation check was
   skipped (F48).

---

### User Story 3 - A reviewer reads a summary instead of ciphertext (Priority: P2)

A reviewer looks at the CI output of a pull request and sees, in plain words, which secrets were
added, rotated, re-keyed, moved (with where each was minted for) and deleted, with deleted
forbidden secrets first. A tool can read the same as JSON.

**Why this priority**: This is how human review of the readable parts becomes enough. It builds
on stories 1 and 2 but delivers separate value to reviewers.

**Independent Test**: For a fixed set of base/change pairs, compare the printed summary and the
`--json` output with expected results.

**Acceptance Scenarios**:

1. **Given** a change that adds two secrets, rotates one and deletes a forbidden one, **When**
   verify runs with `--base`, **Then** the summary shows the deletion first, then each other change
   once, each with its host and name (F14).
2. **Given** the same change, **When** verify runs with `--json`, **Then** the output carries the
   same verdict and summary in a stable, documented structure.

---

### User Story 4 - A re-key and a move are recognised, not mistaken for tampering (Priority: P2)

The operator re-keys files with `sops updatekeys`, or moves a file to another host's path with
`git mv` and a re-key. The receipt is unchanged and still verifies; with `--base` the verifier
reports a re-key or a move rather than a rotation, and rotation protection follows the secret.
Recipient lines rewritten without a change of recipients are refused.

**Why this priority**: The receipt format must survive a re-key from day one (F65), or every
receipt issued would break at the first key change. Fixing it now, before anything depends on
it, is the point of this milestone.

**Independent Test**: With the pinned `sops` command line, re-key and move test files, then run
verify with and without `--base`.

**Acceptance Scenarios**:

1. **Given** a minted `rotation: forbidden` file, **When** it is re-keyed with the pinned `sops`
   to the recipients `.sops.yaml` now assigns, **Then** its content hash is unchanged and verify
   without `--base` passes (F67, N12).
2. **Given** a base and a change where only a file's recipient lines differ and its set of
   recipients changed, **When** verify runs with `--base` and the base's `.sops.yaml` already
   assigns the new recipients, **Then** it passes and the summary lists a re-key (F67).
3. **Given** a change that rewrites a file's recipient lines for the same set of recipients,
   **When** verify runs with `--base`, **Then** it fails (F67, F65).
4. **Given** a file moved with `git mv` to another host's path and re-keyed for that host,
   **When** verify runs with `--base`, **Then** it passes and reports "moved from <old path>;
   minted for <host>" (F69, F12).
5. **Given** an unchanged copy of a file at another host's path, **When** verify runs, **Then** it
   fails on recipients (F14 check 4, F69).
6. **Given** a newly minted file whose recipients match the base's previous `.sops.yaml` but not
   the current one, **When** verify runs with `--base`, **Then** the message names that cause
   (F82).

---

### User Story 5 - Every change to Mintmark is built, tested and scanned (Priority: P3)

A contributor (person or agent) pushes a branch or opens a pull request. CI builds the code, runs
`go vet`, runs the full test suite with the pinned `sops` command line installed, and runs
`govulncheck`. Any failure blocks the change. Dependency and action updates arrive as Renovate
pull requests and pass the same CI; none merges automatically.

**Why this priority**: It protects every later milestone, but delivers nothing to an integrator
on its own.

**Independent Test**: Open a pull request with a deliberately failing test and one with a
passing change; check that the first is marked failed and the second passed.

**Acceptance Scenarios**:

1. **Given** a push or pull request, **When** CI runs, **Then** build, vet, tests and
   vulnerability scan all run, and the run fails if any of them fails (N10).
2. **Given** the CI workflow files, **When** they are inspected, **Then** every third-party action
   is pinned by full commit hash, and the `sops` and Go versions are pinned exactly (N10).
3. **Given** a new version of a Go module, an action or the `sops` command line, **When** Renovate
   runs, **Then** it opens a pull request, with the SOPS Go module and `sops` command line grouped
   together, and does not merge it automatically (N10).

---

### Edge Cases

- A secret file with a `.mint` receipt and a `.seal` beside it, or a `.mint` or `.seal` with no
  secret file beside it: fails (F14 check 1).
- A non-dotenv SOPS file (YAML, JSON) or a hand-written `.env.sops`: fails as having no receipt,
  since seals arrive in milestone 3. There is no switch to skip it (section 14, "No shortcuts").
- A receipt in a format version the verifier does not know, or with a line it does not expect,
  a duplicate field, a missing field, or trailing content after the signature: fails (F61, N3).
- A receipt whose `rotation` is neither `allowed` nor `forbidden`: fails (F44).
- A post-quantum recipient line about 1,960 characters long: accepted; no length limit shorter
  than that applies anywhere (F29).
- A recipient of a type other than native age (PGP, KMS, plugin): fails (F29). In a secret file,
  strict parsing refuses it (check 5, which runs before check 4); in the `.sops.yaml` rule for the
  path, check 4 does.
- A SOPS file whose path matches no `.sops.yaml` rule: fails check 4, naming the path.
- A file without a final newline, or with an empty or comment line: fails strict parsing; it is
  never repaired (N3).
- `--base` given a ref that does not exist, or verify run outside a Git checkout: fails as a
  usage error, distinguishable from a verification failure.
- A forbidden secret deleted in one change and minted again in a later one: CI passes the second
  change (the base no longer holds it); the host ledger in milestone 6 refuses it (F47, F73).
  This spec documents the limit rather than hiding it.
- The same secret moved and changed in one change: treated as a change of content for rotation
  protection, not as a move.

## Requirements *(mandatory)*

### Functional Requirements

**Receipt format**

- **FR-001**: A receipt MUST have exactly the format and fields of F11 and F13, version
  `mintmark/v1` (F61), with `rotation` (F45), `minted_for` (F12) and `minted_by` (F84), and no
  path. The plan fixes
  the exact grammar: field order, allowed characters in each field, and maximum lengths, all
  consistent with the request rules of section 5.2.
- **FR-002**: Receipts MUST be parsed strictly: an unknown, missing, duplicated or out-of-order
  field, a control character, a missing or extra blank line, or any content after the signature
  block fails (N3).
- **FR-003**: The receipt signature MUST be an SSH signature under namespace `mintmark/v1`,
  checked against a given `allowed_signers` file (F11, F14 check 2), by a key whose entry lists
  the receipt's `minted_by` among its principals (F84). Mintmark MUST NOT read any
  private key to do so, and the verifier MUST NOT need one (F15, invariant 2).

**Content hash and strict parsing (the canonical line handling F65 leaves to this spec)**

- **FR-004**: A dotenv secret file MUST be read as a sequence of lines, each ending in a single
  LF. A file that does not end in LF, or contains a CR anywhere, fails; it is never normalised.
- **FR-005**: The recipient lines are exactly those whose key matches
  `sops_age__list_<N>__map_recipient` or `sops_age__list_<N>__map_enc`, where `<N>` is a decimal
  number with no leading zeros. `content_sha256` MUST be the lowercase hex SHA-256 of every other
  line, in file order, each with its terminating LF. This MUST equal the output of the F16
  command (`grep -vE '^sops_age__list_[0-9]+__map_(recipient|enc)=' FILE | sha256sum`) on every
  file that passes strict parsing.
- **FR-006**: Strict parsing MUST, before hashing, refuse: any line that is not `KEY=VALUE`
  (including empty and comment lines); a duplicate key; a `sops_` key not in the fixed list for
  the pinned SOPS version; a recipient pair with either half missing; recipient numbering that is
  not `0, 1, 2…`; a file with no recipients; and any non-`sops_` value that is not `ENC[...]`
  (F65, F14 check 5).
- **FR-007**: The list of recognised `sops_` keys MUST be fixed in the code for the pinned SOPS
  version, and a test MUST compare it with what the pinned `sops` command line writes, so a SOPS
  upgrade that adds a key fails the build rather than the verifier silently ignoring it.

**`mintmark verify`**

- **FR-008**: `mintmark verify` MUST perform F14 checks 1 to 7, 9 and 10 on every secret file
  under the given paths (default: the whole repository), and fail with a clear message naming the
  file and the check on the first problem. Checks 8 and 11 and the seal and approval parts of
  checks 1, 2, 6 and 7 arrive with milestones 3 and 6 (see Assumptions).
- **FR-009**: Check 4 MUST match each file's path against `.sops.yaml` the way `sops` itself
  does, and compare recipient sets exactly; it MUST apply the post-quantum rule unless
  `--allow-classic-recipients` is given (F66, F29).
- **FR-010**: Without `--base`, verify MUST say that the rotation check was skipped (F48).
- **FR-010a**: Verify MUST read the minter's public keys from `.mintmark/allowed_signers` at the
  repository root by default, or from the path given with `--allowed-signers <path>` (on a deploy
  host, the pinned `/etc/mintmark/allowed_signers`). A missing file is a "could not run" error,
  never a pass.
- **FR-011**: With `--base <ref>`, verify MUST read its trust files (`.sops.yaml` and everything
  under `.mintmark/`) from that ref, never from the change, and fail on any change to them,
  including a file added under `.mintmark/`, with "trust file changed: needs operator review",
  naming the file (F59). When the change also touches any other file, the failure lists those
  files and says to change trust files in a change of their own (F59, "a trust file changes
  alone"). In this milestone there is no exception: a
  `.sops.yaml` change made for a re-key fails too, until milestone 3 adds F59's signed-re-key
  exception.
- **FR-012**: With `--base`, verify MUST apply rotation protection keyed by each receipt's
  `minted_for` and `name`, as F46 and F14 check 7 describe, and refuse recipient lines rewritten
  for an unchanged set of recipients (F67).
- **FR-013**: With `--base`, verify MUST recognise and report a re-key (F67) and a move (F69), and
  name the F82 cause when check 4 fails on a new file encrypted to the base's previous
  `.sops.yaml`.
- **FR-014**: With `--base`, verify MUST print the change summary of F14 (added, rotated,
  re-keyed, moved with `minted_for`, deleted, deleted forbidden secrets first). With `--json` it
  MUST print the verdict and summary as JSON in a documented, versioned structure.
- **FR-014a**: Verify MUST fail if the repository holds any file named `.env` that is not
  SOPS-encrypted, naming it (section 8, item 4). The repository is what Git would commit:
  tracked files and untracked files that are not ignored (F14); an ignored `.env` is not part of
  it, a force-added one is.
- **FR-015**: Verify MUST need no network access and no private key, and read only the
  repository and the files named on its command line (F15). It MUST NOT write to the repository
  or the Git object store; its only write is one private temporary directory (mode 0700) for the
  base's `.sops.yaml`, removed before it exits (research R6). It MUST NOT print any decrypted
  value, because it never decrypts.
- **FR-016**: Verify MUST exit with distinct statuses for "verified", "verification failed" and
  "could not run" (bad arguments, missing ref, unreadable file).
- **FR-017**: The README MUST show how to check a receipt by hand with `ssh-keygen -Y verify` and
  the F16 hash command (F16).

**Tests (N12, the parts that concern this milestone)**

- **FR-018**: Tests MUST cover every verifier item in N12 that this milestone delivers: strict
  parsing, re-keying with the pinned `sops`, moves, the verifier's rejection list, `--base` and
  trust files, earlier receipt formats (only `mintmark/v1` exists so far) and CRLF.
- **FR-019**: Tests MUST generate their age and SSH keys at run time; no private key is committed
  (AGENTS.md). Test files are made by test helpers, not by a server.
- **FR-020**: Each acceptance scenario above MUST have at least one automated test, named with
  the requirement it covers, so coverage of the product spec's requirements can be traced.

**The project's own CI and dependency updates**

- **FR-021**: Every push and pull request MUST run the build, `go vet`, the tests and
  `govulncheck`, with the pinned `sops` command line installed; any failure fails the run (N10).
  The same run MUST also happen weekly on the default branch, so a newly published
  vulnerability is found without waiting for a change.
- **FR-022**: Workflow actions MUST be pinned by commit, and Go, `sops` and `govulncheck` by exact
  version (N10).
- **FR-023**: Renovate MUST propose updates to Go modules, actions and pinned tool versions,
  group the SOPS Go module with the `sops` command line, and merge nothing automatically (N10).

### Key Entities

- **Minted secret file**: a SOPS dotenv file holding one variable (F4). Identified for rotation
  purposes by its receipt's `minted_for` and `name`, never by its path.
- **Receipt**: the signed text manifest beside a minted file (F11). Binds content hash, name,
  service, host minted for, rotation rule, requester, minter name, request ID, time and comment.
- **Recipient lines and content lines**: the two parts of a dotenv SOPS file; only content lines
  are hashed (F65).
- **Trust files**: `.sops.yaml` and everything under `.mintmark/` (in this milestone,
  `.mintmark/allowed_signers`; `.mintmark/operator_signers` joins it in milestone 3) (F59).
- **Change summary**: the per-secret classification of a change relative to a base ref: added,
  rotated, re-keyed, moved, deleted.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Every counterexample in the acceptance scenarios is refused, and every legitimate
  case (fresh mint, allowed rotation, re-key, move, deletion) is accepted: 100%, with no
  exceptions or skip switches.
- **SC-002**: For every valid test file, the hash the verifier computes equals the F16 hand
  command's output, so anyone can check a receipt without Mintmark's code.
- **SC-003**: Re-keying a file with the pinned `sops` never changes its content hash; changing any
  non-recipient line always does (checked on every test file).
- **SC-004**: Every failure names a check id, the file, and a non-empty explanation; and these
  causes each carry a hint saying what to do: CRLF line endings, a new file encrypted to the
  previous `.sops.yaml` (F82), a shallow clone missing the base, a key not in `allowed_signers`,
  and a `minted_by` not listed for its key. Checked by tests on every failure path.
- **SC-005**: Verifying a repository of 1,000 secret files, with `--base`, completes in under 10
  seconds on an ordinary CI runner.
- **SC-006**: A pull request to Mintmark that breaks the build, a test, `go vet` or the
  vulnerability scan cannot show a passing CI run.

## Assumptions

- **Milestone 3 brings operator keys.** Seals (F72), approvals (F83), `--operator-signers` and
  check 8, `--signed-by` (F70), and F59's re-key exception for a signed `.sops.yaml` are not in
  this milestone. Until then, a hand-written or non-dotenv SOPS file fails check 1, and any change
  to `.sops.yaml` fails under `--base`, including the one a re-key makes. A re-key is therefore
  shown in this milestone as: the file passes without `--base`, and with `--base` once the base
  already holds the new `.sops.yaml`.
- **Milestone 6 brings the secrets index** (F81, check 11) and the host ledger (F73). Verify in
  this milestone does not check index files.
- **`--max-age` (F17, may) is not in this milestone.**
- "Hand-made test files" means files built by test helpers with throwaway keys and the pinned
  `sops`, not by a running minter. A test helper that signs receipts runs `ssh-keygen` against a
  throwaway key it generated, the same way the minter will.
- Verify reads the base ref through the local Git repository; CI checkouts must fetch enough
  history for the base ref to exist (documented in section 8's integration example).
- The project's CI runs on GitHub Actions, on Linux, since the repository is hosted on GitHub and
  the verifier's users (CI runners, deploy hosts) are Linux. Cross-platform builds wait for the
  release milestone.
- Versions are pinned at those in decision record 0001 or later: SOPS 3.13.3 or newer, age 1.4.0
  or newer, Go 1.27 or newer.
