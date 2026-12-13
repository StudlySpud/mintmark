# Data model: Operator-signed policy, seals, approvals and the operator commands

Entities this milestone adds or changes, their fields, rules and relationships. Exact grammars are
in [contracts/](contracts/); this file says how the pieces relate. Milestone 2's model
(`specs/001-receipt-verify-ci/data-model.md`) still holds for receipts, secret files and the
change summary, except where changed below.

## Policy

Parsed from `policy.yaml` ([contracts/policy-format.md](contracts/policy-format.md)).

| Field | Type | Notes |
|---|---|---|
| `PathTemplate` | string | `{host}`, `{service}`, `{name}` each once |
| `UnencryptedSuffixes` | []string | default `["_unencrypted"]` |
| `RequireServicePrefix` | bool | default true (F64); used by the minter in milestone 4 |
| `SopsConfigFile` | string | container path; only the minter reads it |
| `AllowClassic` | bool | F66 |
| `OperatorRecipients` | []Recipient | F68 |
| `OperatorRecipientCheck` | `error` \| `warn` | F68 |
| `Hosts` | ordered map host name → `HostSource` | 1 to 256 |

**HostSource**: either `SopsConfig` or `Inline([]Recipient)`.

**Resolved host** (computed by the checks, never stored): host name, sample path, recipient set,
and where it came from (inline or the matched `.sops.yaml` rule's index).

**Findings**: the checks' result, a list of `{severity: error|warning, check: 1..8, host(s),
recipient?, message}`. A policy is **valid** when there is no error.

## Signed file (policy, `.sops.yaml`)

| Field | Notes |
|---|---|
| `Path` | `.mintmark/policy.yaml` (or `--policy`) / `.sops.yaml` |
| `SigPath` | `Path + ".sig"` |
| `Namespace` | `mintmark-policy/v1` / `mintmark-sops/v1` |
| `Signature` | decoded SSHSIG (key, namespace, hash, signature) |

**States**: *unsigned* (no `.sig`), *stale* (a `.sig` that does not verify for the current
content, e.g. edited after signing), *signed by untrusted key*, *valid*. `sign` and `rekey` move a
file from any state to *valid*; `rekey` signs only files that are not *valid* (FR-026a).

## Operator key and signer entry

| Field | Notes |
|---|---|
| `Principal` | default `operator`; the operator's name, written into seals and approvals (F85) |
| `Namespaces` | the four operator namespaces when written by Mintmark |
| `ValidAfter`, `ValidBefore` | optional, set by hand (F70) |
| `KeyType` | one of the three in F39 |
| `PublicKey` | wire form |
| `Fingerprint` | `SHA256:…`, the key's identity everywhere |
| `Comment` | free text, kept as written |

An entry lives in one of three **operator signer files** (data directory, host, repository).
Milestone 2's minter entries (`allowed_signers`) are the other kind; the same key in both is a
setup error (invariant 7).

## Seal

([contracts/seal-format.md](contracts/seal-format.md))

| Field | Notes |
|---|---|
| `ContentSHA256` | dotenv: F65 hash; other formats: whole file |
| `Names` | dotenv only, sorted |
| `SealedBy` | the operator's name: a principal of the verifying key's entry (F85) |
| `SealedAt` | key validity is judged at this time |
| `Manifest` | the signed bytes |
| `Signature` | operator key, `mintmark-seal/v1` |

**Sealed file**: a SOPS file with a seal and no receipt. Identity for the change summary: its
**path** (sealed files have no `minted_for`/`name`). Re-signing a seal changes `Signature`, and
`SealedBy` when the new key's name differs; `SealedAt` never.

**States of a sealed file** (as seen by `seal`, `rekey` and resume, research R10):

```text
sealed ──(sops edit, content changes)──▶ stale ──(seal / edit)──▶ sealed
sealed ──(rekey, dotenv)──▶ sealed                      (hash survives, F65)
sealed ──(rekey, other format)──▶ stale ──(re-seal in the same run, or resume with a pending copy)──▶ sealed
unsealed ──(seal / seal --all)──▶ sealed
```

## Approval

([contracts/approval-format.md](contracts/approval-format.md))

| Field | Notes |
|---|---|
| `MintedFor`, `Name` | for a minted secret |
| `Path` | for a sealed file (instead of the two above) |
| `FromSHA256`, `ToSHA256` | the one transition approved |
| `Reason` | the operator's text |
| `AcceptedBy` | the operator's name: a principal of the verifying key's entry (F85) |
| `AcceptedAt` | key validity judged here |

**Matching** (CI, research R12): an approval at `<file>.accept` in the change **matches** a
forbidden change when its identity equals the base receipt's `(minted_for, name)`, `FromSHA256`
equals the base content hash and `ToSHA256` the change's. A matching, validly signed approval turns
the rotation failure into an approved change. A non-matching approval is **inert**.

## Change (milestone 2's, extended)

| Field | Change |
|---|---|
| `Kind` | adds `changed`, for a sealed file given new content with a valid seal |
| `Sealed` | new: true for a sealed file, identified by path |
| `Approval` | new: `{Reason, AcceptedAt}` of the approval that let a forbidden change through, else nil |
| `MintedFor`, `Name`, `Service`, `Rotation`, `MintedBy` | empty for sealed files |

**Order in the summary**: approved forbidden changes, then deleted forbidden secrets, then the rest
as in milestone 2.

## Verdict (milestone 2's, extended)

| Field | Change |
|---|---|
| `OperatorCheck` | new: `done` or `skipped` (no operator signers file) |
| `Counts.Seals`, `Counts.Approvals` | new |

## Pending re-key copy (operator commands only)

Research R10. Not in the repository.

| Field | Notes |
|---|---|
| Location | `$XDG_STATE_HOME/mintmark/pending/<sha256 of the repository's absolute path>/<sha256 of the file's repository path>` (falls back to `~/.local/state`) |
| Content | the sealed non-dotenv file's ciphertext before re-keying, byte for byte |
| Lifetime | written before `sops updatekeys`; removed after the new seal is written |

## Plan (operator commands)

What `rekey`, `move`, `seal --all` and `sign` show before asking: a list of actions
(`sign <file>`, `updatekeys <file>`, `reseal <file>`, `copy <from> <to>`, `remove <file>`,
`seal <file>`), with per-host recipient changes for `rekey` and touches needed. `--dry-run`
prints it and stops. Every action is safe to repeat (research R10), so a plan recomputed after an
interruption contains only what is left.
