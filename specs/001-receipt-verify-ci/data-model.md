# Data model: Receipt format, `mintmark verify` and the project's CI

The verifier's in-memory model. Nothing is stored: `verify` reads the repository (and, with
`--base`, one Git commit), decides, and exits. Formats are in [contracts/](contracts/).

## Entities

### SecretFile

A SOPS-encrypted file found in the tree (research R9).

| Field | Notes |
|---|---|
| `path` | Repository-relative, forward slashes |
| `format` | `dotenv`, or `other` (YAML, JSON, INI, binary). `other` always fails `pairing` in this milestone |
| `bytes` | Raw content, at most 1 MiB |
| `content_lines` | Non-recipient lines, in order (dotenv only) |
| `content_hash` | SHA-256 of `content_lines` ([secret-file.md](contracts/secret-file.md)) |
| `variables` | Content keys, in order |
| `recipients` | Ordered list of (index, recipient, enc) pairs |
| `recipient_set` | The set of recipient strings: what check 4 compares and check 9 groups by |
| `recipient_lines_hash` | SHA-256 of the recipient lines, in order: lets `rotation` tell "rewritten" from "unchanged" |

### Receipt

Parsed from `<path>.mint` ([receipt-format.md](contracts/receipt-format.md)).

| Field | Notes |
|---|---|
| `path` | Of the `.mint` file |
| `manifest` | The signed bytes |
| `content_sha256`, `name`, `service`, `minted_for`, `rotation`, `requester`, `minted_by`, `request_id`, `minted_at`, `comment` | As in the contract; `comment` optional |
| `signature` | Decoded SSHSIG: public key, namespace, hash algorithm, signature |
| `signer` | The `allowed_signers` entry that verified it; `minted_by` is one of its principals (F84) |

**Identity**: a minted secret is identified by `(minted_for, name)` (F14 check 7). Within one
tree, at most one receipt per identity; a second is a `rotation` failure ("collides").

### AllowedSigner

One entry of `allowed_signers` (research R5): `principals` (minter names, no wildcards),
`public_key` (`ssh-ed25519`), `namespaces` (optional list), `valid_after`, `valid_before`
(optional times).

### CreationRules

The `.sops.yaml` in use: from the working tree without `--base`, from the base commit with it.
Answers "which recipients does this path get?" through SOPS's own matcher (research R6).

### Tree

Everything `verify` reads from one side of a comparison: the working tree (the change) or the
base commit. Holds `secret_files`, `receipts` keyed by path and by identity, `creation_rules`,
and the bytes of every trust file (`.sops.yaml`, everything under `.mintmark/`).

### Change

One entry of the change summary, from comparing the base `Tree` with the working `Tree` by
identity. **Rows are tried in order; the first that matches decides.**

| # | Base | Change | Same receipt and content hash? | Recipients | Path | Kind |
|---|---|---|---|---|---|---|
| 1 | present | absent | | | | `deleted` (listed first if `rotation: forbidden`) |
| 2 | absent | present | | | | `added` |
| 3 | present | present | no | | | `rotated`; **fail** `rotation` if the base receipt says `forbidden` (F46) |
| 4 | present | present | yes | same set, recipient lines differ | any | **fail** `rotation` (F67) |
| 5 | present | present | yes | any | different | `moved` (whether re-keyed or not) |
| 6 | present | present | yes | set changed | same | `rekeyed` |
| 7 | present | present | yes | same set, same lines | same | unchanged, not listed |

Row 4 comes before row 5, so a move cannot hide recipient lines rewritten for an unchanged set.

**Replacement** (added in milestone 4, product spec F46): before the rows, an identity present
only in the change is matched to one present only at the base that it replaces: first one whose
base file is at the new file's path, then a `rotation: forbidden` one with the same `service`
and `name` under any host. A matched pair is judged by row 3 as one secret (listed as `rotated`,
not as `deleted` and `added`), and row 3 also fails when a forbidden secret's new receipt says
`rotation: allowed`, approved or not. The rule lives in `internal/rotation`, shared with
`mintmark accept`.

"Same receipt" means byte-identical `.mint` files. A changed receipt with unchanged content
cannot come from the minter (a new mint has new content) and is treated as `rotated`.

### Verdict

`result` (`verified`, `failed`, `error`), the first `failure` (check id, path, message, hint),
`rotation_check` (`done`, `skipped`), `counts`, and `changes` (with `--base`). Rendered as text or
JSON ([verify-cli.md](contracts/verify-cli.md)).

## Validation rules, by source

| Rule | Where defined |
|---|---|
| Receipt grammar, field patterns | [receipt-format.md](contracts/receipt-format.md), section 5.2, F20 |
| Line handling, keys, values, recipients, hash | [secret-file.md](contracts/secret-file.md), F65 |
| Recognised `sops_` keys | research R3 |
| Recipient types | F29, F66, research R7 |
| Bounds | research R10 |
| Trust files and base reads | F59, research R8 |
