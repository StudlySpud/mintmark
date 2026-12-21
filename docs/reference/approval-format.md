# Approval format `mintmark-accept/v1`

The exact grammar of an `.accept`: the operator's signed approval of **one** transition of
one secret, from one content hash to another. Frozen once issued. `mintmark accept`
writes exactly this; `verify` and `render` accept exactly this.

## Where it lives

Beside the secret file in the change: `<file>.accept`. It has no meaning without that file
(verify's `pairing` check).

## Layout

As a receipt: manifest, one empty line, armored signature over the manifest bytes, nothing after
it. UTF-8, LF only, at most 8 KiB.

## Manifest

Line 1 is exactly `mintmark-accept/v1`. Then, in this order, **one** of two identity forms,
followed by the common fields:

**For a minted secret**

| # | Key | Value |
|---|---|---|
| 1 | `minted_for` | host name, `^[a-z0-9][a-z0-9.-]{0,62}$`: the secret's receipt's `minted_for` |
| 2 | `name` | the receipt's `name` (receipt rule) |

**For a sealed file**

| # | Key | Value |
|---|---|---|
| 1 | `path` | the file's path from the repository root: 1 to 4096 bytes of UTF-8 with no control character, segments separated by `/`, no empty, `.` or `..` segment, no leading `/` or space, and no invisible format character (such as one that reverses the text after it). `mintmark accept` refuses any other path before signing |

**Common, after the identity**

| # | Key | Value |
|---|---|---|
| a | `from_sha256` | 64 lowercase hex: the content hash approved **from** (the base's, for a forbidden change; the current one, for a rollback) |
| b | `to_sha256` | 64 lowercase hex: the content hash approved **to**; differs from `from_sha256` |
| c | `reason` | 1 to 200 characters by the receipt's `comment` rule (graphic Unicode and ASCII space, no format characters, no leading or trailing space); typed by the operator, never filled from a file |
| d | `accepted_by` | the operator's name, `^[a-z0-9][a-z0-9.-]{0,62}$`: a principal of the signing key's entry in the operator signers |
| e | `accepted_at` | `YYYY-MM-DDTHH:MM:SSZ`, UTC, a real date and time |

Mixing the two identity forms, any other key, a missing or repeated key, keys out of order or a
value outside its rule fails the approval. Content hashes are computed as for the file's receipt
or seal.

## Signature

Namespace **`mintmark-accept/v1`**, otherwise as for a seal ([seal-format.md](seal-format.md)):
an operator key from the operator signers in use (in CI, **the base's**), whose entry's
principals include `accepted_by`, valid at `accepted_at`, user presence required for
security keys.

## What `verify` does with it

- Every `.accept` must have its file, parse, and carry a valid signature, wherever it is.
- With `--base`, a forbidden secret given new content passes only when `<new file>.accept` has
  `minted_for` and `name` equal to the base receipt's, `from_sha256` equal to the base's content
  hash and `to_sha256` equal to the change's. Each mismatch is named.
- Otherwise an approval is **inert**: it is not an error, and it lets nothing through in CI. A
  rollback or sealed-file approval matters only to the host ledger ([ledger-format.md](ledger-format.md)).

## Re-signing

`mintmark sign` re-signs an approval (`--all-approvals`, or the `.accept` named) by replacing
its signature. The manifest, `accepted_at` included, is unchanged, except `accepted_by`, which
becomes the new key's name when that differs. It refuses an approval whose
current signature does not verify, and refuses to sign when the new key's entry would not accept
the signature at `accepted_at` (its validity or namespaces), so a valid approval is never
replaced by one `verify` rejects.

## Example

```text
mintmark-accept/v1
minted_for: app-host-02
name: MYAPP_DATA_KEY
from_sha256: 9f2c4b1a7e6d5c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1de41a
to_sha256: 77ab3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f0c19
reason: suspected leak; data re-encrypted with the new key first
accepted_by: alice
accepted_at: 2026-12-06T09:10:11Z

-----BEGIN SSH SIGNATURE-----
...
-----END SSH SIGNATURE-----
```
