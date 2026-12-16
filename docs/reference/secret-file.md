# Dotenv secret file: strict parsing and content hash

How `mintmark verify` reads a minted dotenv secret file, and what its content hash covers.
Fixed for good once receipts exist: changing it would break every receipt already issued.

## Lines

- The file is a sequence of lines, each ending in exactly one LF (`0x0A`). The last byte is LF.
- No CR (`0x0D`) anywhere. A CR fails with the line-endings hint (verify's `line-endings` check).
- Every line is `KEY=VALUE`: `KEY` is everything before the first `=`, and is not empty.
  Empty lines and `#` comment lines fail.
- No line is longer than 64 KiB; the file is at most 1 MiB. A larger file is still recognised as
  SOPS-encrypted, from its last MiB, where SOPS writes its metadata, and fails.

## Keys

- A key starting `sops_` is **metadata**. It must be one of the recognised keys for the pinned
  SOPS version (listed below): required, permitted, or recognised-but-refused (which fails with its
  own message). Any other `sops_` key fails as unknown.
- Every other key is **content**, matching `^[A-Za-z_][A-Za-z0-9_]*$`. A minted file's single
  content key must also equal its receipt's `name` (check 6).
- No key appears twice.

## Values

- A content value, and `sops_mac`, must be exactly
  `ENC[AES256_GCM,data:<b64>,iv:<b64>,tag:<b64>,type:<type>]`, standard base64 with padding,
  where `<type>` is `str` for content values and `sops_mac`. Anything else fails as unencrypted or
  malformed (check 5).
- `sops_version` is `^[0-9]+\.[0-9]+\.[0-9]+$`. `sops_lastmodified` is an RFC 3339 UTC time.
  `sops_unencrypted_suffix`, if present, is `_unencrypted`.

## Recipients

- The **recipient lines** are exactly those whose key matches
  `^sops_age__list_(0|[1-9][0-9]*)__map_(recipient|enc)$`.
- For `N = 0 … n-1` each of `__map_recipient` and `__map_enc` is present exactly once; no gap, no
  extra index; `1 ≤ n ≤ 64`. Their order in the file is not constrained.
- Each `__map_recipient` value is an age recipient: classic (`age1…`) or post-quantum (`age1pq1…`).
  Plugin and SSH recipients fail parsing. The same recipient twice fails.
- Each `__map_enc` value is an armored age file as SOPS writes it (newlines escaped as `\n`),
  starting `-----BEGIN AGE ENCRYPTED FILE-----`.
- The **recipient set** of a file is the set of its `__map_recipient` values.

## Content hash

`content_sha256` is the lowercase hex SHA-256 of the concatenation, in file order, of every line
that is **not** a recipient line, each line including its terminating LF.

For any file that passes strict parsing, this equals

```bash
grep -vE '^sops_age__list_[0-9]+__map_(recipient|enc)=' FILE | sha256sum
```

(`mintmark verify`'s hash). A test asserts the equality on every valid test file.

## Recognised `sops_` keys (SOPS 3.13.3)

| Class | Keys | Effect |
|---|---|---|
| Required | `sops_version`, `sops_mac`, `sops_lastmodified`, and the recipient lines | Must be present |
| Permitted | `sops_unencrypted_suffix` | Allowed (the minter writes it) |
| Refused: partial encryption | `sops_encrypted_suffix`, `sops_unencrypted_regex`, `sops_encrypted_regex`, `sops_unencrypted_comment_regex`, `sops_encrypted_comment_regex`, `sops_mac_only_encrypted` | Fails, naming the setting |
| Refused: other key types | keys starting `sops_pgp__`, `sops_kms__`, `sops_gcp_kms__`, `sops_azure_kv__`, `sops_hc_vault__`, `sops_hckms__` | Fails: only age recipients |
| Refused: key groups | keys starting `sops_key_groups__`, and `sops_shamir_threshold` | Fails |
| Unknown | any other key starting `sops_` | Fails |

A test runs the pinned `sops` and fails if it writes a `sops_` key outside this table, so a SOPS
upgrade that adds one is caught before release.

## Order of checks

Bounds, then line endings, then line syntax, then keys, then values, then recipients, then the
hash. The first failure is reported, naming the file and, where there is one, the line number.
Values are never printed in messages: only keys, line numbers and the rule broken.
