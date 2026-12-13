# Seal format `mintmark-seal/v1`

The exact grammar of a `.seal` (F72): the operator's signed approval of one hand-written
ciphertext. Once a seal in this format exists, this grammar never changes; a new format gets a
new version line (F61). `mintmark seal`, `edit`, `rekey`, `move` and `sign` write exactly this;
`verify` (and `render`, milestone 6) accept exactly this.

## Which files are sealed

A **sealed file** is a SOPS file (milestone 2's detection) with a `<file>.seal` beside it and no
`<file>.mint`. Any format: dotenv (`.env.sops`, `*.env.sops`), YAML, JSON, INI or binary.

## Layout

As a receipt ([docs/reference/receipt-format.md](../../../docs/reference/receipt-format.md)):
manifest, one empty line, armored signature over the manifest bytes, nothing after it. UTF-8,
LF only, at most 64 KiB.

## Manifest

Line 1 is exactly `mintmark-seal/v1`. Then, in this order, `<key>: <value>`:

| # | Key | Required | Value |
|---|---|---|---|
| 1 | `content_sha256` | yes | 64 lowercase hex characters: for a dotenv file, its content hash as for a receipt (F65, [secret-file.md](../../../docs/reference/secret-file.md)); for any other format, the SHA-256 of the whole file |
| 2 | `names` | dotenv only | the file's variable names, sorted by byte value, separated by `,` with no spaces, no duplicates, 1 to 1,024 names, each `^[A-Za-z_][A-Za-z0-9_]{0,127}$` and not starting `sops_` (research R7) |
| 3 | `sealed_by` | yes | the operator's name, `^[a-z0-9][a-z0-9.-]{0,62}$`: a principal of the signing key's entry in the operator signers (F85) |
| 4 | `sealed_at` | yes | `YYYY-MM-DDTHH:MM:SSZ`, UTC, a real date and time |

`names` is present exactly when the sealed file is a dotenv file; present for another format, or
absent for a dotenv file, fails. Any other key, a missing or repeated key, keys out of order, a
value outside its rule, a tab or any control character fails the seal.

## Signature

Namespace **`mintmark-seal/v1`**, hash `sha512`, key of type `ssh-ed25519`,
`sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com` (F39), from the **operator
signers** in use, never the minter's `allowed_signers`. The entry's options must permit the
namespace, its principals must include `sealed_by` (F85), and its `valid-after`/`valid-before`,
if any, must contain `sealed_at` (F70). A mismatch names both the claimed name and the entry's
principals. A security-key signature must have the user-presence flag set (research R2).

## What `verify` checks for a sealed file

F14 checks 1 (pairing), 2 (this signature), 3 (`content_sha256`), 4 (recipients, read for
non-dotenv formats from the format's SOPS metadata, research R8), 6 (`names` equal the file's
variable names) and 10 (LF); for a dotenv file also 5 (strict parsing, with encrypted comment lines
allowed, research R7) and 9 (no name on two files of one host).

## Re-signing

`mintmark sign` re-signs a seal by replacing its signature. The manifest, `sealed_at` included,
is unchanged, except `sealed_by`, which becomes the new key's name when that differs (FR-010,
F70, F85). It refuses a seal whose current signature does not verify, and refuses to sign
when the new key's entry would not accept the signature at `sealed_at` (its validity or
namespaces).

## Example

```text
mintmark-seal/v1
content_sha256: 41d0b3f5c9a2e8d17f6b4c0a9e3d2f1b8c7a6e5d4c3b2a1f0e9d8c7b6a5f47be2
names: SMTP_PASSWORD,VENDOR_API_TOKEN
sealed_by: alice
sealed_at: 2026-12-06T09:10:11Z

-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20...
-----END SSH SIGNATURE-----
```

## Checking one by hand (F16)

```bash
s=hosts/app-host-02/.env.sops.seal
sed '/^$/,$d' "$s" > manifest
sed '1,/^$/d' "$s" > signature
ssh-keygen -Y verify -f .mintmark/operator_signers -I "$(sed -n 's/^sealed_by: //p' manifest)" \
  -n mintmark-seal/v1 -s signature < manifest
grep -vE '^sops_age__list_[0-9]+__map_(recipient|enc)=' "${s%.seal}" | sha256sum   # dotenv
sha256sum "${s%.seal}"                                                           # other formats
```
