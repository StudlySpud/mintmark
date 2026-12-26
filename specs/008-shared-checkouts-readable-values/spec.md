# Feature Specification: Readable values, shared checkouts and release provenance

**Created**: 2026-12-25

**Status**: Built

**Input**: The operator asked for four changes, to be released together as `v1.1.0`:

1. Sealed YAML, JSON and INI files may keep SOPS's `_unencrypted` keys; `seal` and `edit` say which
   keys are readable, and the documents stop claiming that every value is encrypted.
2. Issue #62: `edit` leaves a file changed but unsealed when another user owns the seal.
3. Issue #61: GitHub build provenance for releases.
4. Issue #59: documentation-only pull requests run only the documentation tests.

This changes behaviour described in [how-it-works](../../docs/how-it-works.md) (*Verify*),
[operator-commands](../../docs/reference/operator-commands.md) (*seal*, *edit*),
[verify](../../docs/reference/verify.md) and [releasing](../../docs/releasing.md), which are updated
in the same change.

## Decisions already made (operator, 2026-12-25)

- `_unencrypted` is SOPS's own convention and an explicit choice by the person who seals the file, so
  it stays allowed. `verify` and `render` do not change: no file that deploys today stops deploying.
- `.env.sops` files stay strict: every value is encrypted.
- Not in this release: delivering or minting YAML, and Kubernetes.

## Requirements

### Readable values

- **FR-001** `seal` and `edit` name each readable part of a YAML, JSON or INI file before `seal` asks and
  when `edit` seals: a key ending `_unencrypted` (the topmost one, standing for all under it), and a
  comment that is not encrypted. Never a value or a comment's text.
- **FR-002** `seal` and `edit` refuse a value that is readable though no key on its path ends
  `_unencrypted`, naming its path. `sops` cannot decrypt such a file. Empty, null and empty-container
  values are not readable values: SOPS leaves them as they are.
- **FR-003** A file whose seal already matches is left alone by `seal`, as before.
- **FR-004** `verify`, `render`, `rekey` and `move` are unchanged, and so is every file format.

### Shared checkouts (#62)

- **FR-005** Before it opens the editor, `edit` checks that it can write the file and its seal, and otherwise stops
  with nothing changed, saying what to do.
- **FR-006** Replacing a file as a user other than root, where the owner cannot be kept: accepted when
  the file keeps its group and its mode lets the group read it. Otherwise refused, as
  before. So a private file (the ledger, the token store) never silently changes hands.
- **FR-007** As root, owner and group are still both kept, or the write fails.
- **FR-008** Rewriting a seal, signature, approval or secrets index keeps the file's mode. A new one is
  0644, as before.
- **FR-009** If sealing still fails after `sops` saved, the message says the way out: `mintmark seal`.

### Provenance (#61)

- **FR-010** The release workflow attests every file in `checksums.txt`, and the image by digest, before
  the draft is published, and verifies each attestation as a user would before publishing. Only the
  release job may write attestations.

### CI (#59)

- **FR-011** When only documents that tests read have changed, CI runs only the tests that read them.
  `main`, the weekly run, manual runs and any change to code still run everything, and so does a failed
  `changes` job.
- **FR-012** A test that starts to read a document without joining the documentation tests fails CI.
