# Contract: minted-file seal `mintmark-seal-minted/v1` (F34, F72; issue #28)

Becomes part of `docs/reference/seal-format.md`. Frozen once issued (F61).

## Where it lives

`<file>.seal`, replacing `<file>.mint`. A file has exactly one of the two (check 1).

## Manifest

| # | Key | Value |
|---|---|---|
| 0 | (line 1) | exactly `mintmark-seal-minted/v1` |
| 1 | `content_sha256` | as the receipt's: F65 |
| 2 | `name` | from the receipt |
| 3 | `service` | from the receipt |
| 4 | `minted_for` | from the receipt |
| 5 | `rotation` | from the receipt |
| 6 | `minted_by` | from the receipt (the minter whose key may have been copied) |
| 7 | `minted_at` | from the receipt |
| 8 | `receipt_sha256` | SHA-256 of the replaced `.mint` file's bytes |
| 9 | `sealed_by` | seal rule (F85) |
| 10 | `sealed_at` | seal rule |

Signature namespace `mintmark-seal-minted/v1`, by an operator key, as for seals.

## Made by

```text
mintmark seal --minted [--confirm-sha256 <hash>] [--repo] [--key] [--operator-signers]
              [--yes | --dry-run] <file>
```

Requires `<file>.mint` to exist and parse (its signature is not checked). Shows the file's content
hash, the receipt's `content_sha256` (they must be equal, else exit 1) and its details, and says
"compare this hash with a record from before the key may have been copied: the receipt in Git
history (`git log -p -- <file>.mint`) or a host's ledger (`mintmark ledger show`)". Writes only
when `--confirm-sha256` equals the hash, or on a terminal after `Proceed? [y/N]`; without either,
refuses. Then removes `<file>.mint`, writes `<file>.seal`, runs the closing `verify`.

## What `verify` and `render` do with it

- Treated as a minted secret, with the seal's fields standing for the receipt's (checks 6, 7, 9,
  the summary); signature against operator keys (check 2).
- With `--base`: a receipt at the base replaced at the same path by a minted-file seal with equal
  `name`, `service`, `minted_for`, `rotation`, `minted_at` and content, signed by a base operator
  key, is reported "vouched for by the operator (receipt replaced)": not a rotation or deletion.
  A minted-file seal whose identity or rotation differs from the receipt it replaces fails.
- Later changes to it are judged exactly as for a minted secret with that rotation (F46, F83).
- On a host: a `minted` ledger entry, same identity, `signed_at` = `minted_at`.

`sign`, `move` and `rekey` handle it as a seal.
