# Receipt format `mintmark/v1`

The exact grammar of a `.mint` receipt (F11, F12, F13, F45, F61, F84). Once a receipt in this
format exists, this grammar never changes; a new format gets a new version line (F61). The minter
(milestone 4) writes exactly this; the verifier accepts exactly this and nothing else.

## Layout

A receipt is UTF-8 text with LF line endings, at most 8 KiB, in three parts:

```text
<manifest>          header line and field lines, each ending in LF
<empty line>        a single LF
<signature>         an armored SSH signature, each line ending in LF; nothing after it
```

The **manifest** is the bytes that are signed: from the first byte through the LF that ends the
last field line. The empty line and the signature are not part of it.

## Manifest

Line 1 is exactly `mintmark/v1`. Then the field lines, **in this order**, each written as
`<key>: <value>` with exactly one space after the colon:

| # | Key | Required | Value |
|---|---|---|---|
| 1 | `content_sha256` | yes | 64 lowercase hex characters: the file's content hash ([secret-file.md](secret-file.md)) |
| 2 | `name` | yes | `^[A-Z][A-Z0-9_]{0,63}$`, not starting `SOPS_`, not ending `_unencrypted` (section 5.2) |
| 3 | `service` | yes | `^[a-z0-9][a-z0-9-]{0,62}$` |
| 4 | `minted_for` | yes | `^[a-z0-9][a-z0-9.-]{0,62}$`, a host name (section 5.2) |
| 5 | `rotation` | yes | `allowed` or `forbidden` (F44, F45) |
| 6 | `requester` | yes | `^[a-z0-9][a-z0-9-]{0,62}$`, the token's name (F19) |
| 7 | `requester_id` | yes | `^tok_[A-Za-z0-9]{22}$`, the token's id, never reused (F11, F20) |
| 8 | `minted_by` | yes | `^[a-z0-9][a-z0-9.-]{0,62}$`, the minter's name (F84) |
| 9 | `request_id` | yes | A version 4 UUID in canonical lowercase form, `8-4-4-4-12` hex |
| 10 | `minted_at` | yes | `YYYY-MM-DDTHH:MM:SSZ`, UTC, a real date and time, no fractions |
| 11 | `comment` | no | 1 to 200 Unicode characters: graphic characters and the ASCII space, no format characters (category Cf), no leading or trailing space. The line is absent when there is no comment |

Any other key, a missing required key, a repeated key, keys out of order, a value outside its
rule, a character outside UTF-8, a CR, a tab, or any control character fails the receipt.

## Signature

An SSH signature as `ssh-keygen -Y sign` writes it (OpenSSH `PROTOCOL.sshsig`):

- first line `-----BEGIN SSH SIGNATURE-----`, last line `-----END SSH SIGNATURE-----`;
- base64 lines between them, each 70 characters except the last, which is 1 to 70;
- the decoded blob is an `SSHSIG` version 1 signature with namespace **`mintmark/v1`**, an empty
  reserved field, hash algorithm **`sha512`**, and a key of type **`ssh-ed25519`** (more types
  may be added later, never removed).

The signature is over the manifest bytes. It is valid if it verifies with a key in the
`allowed_signers` in use (see [verify.md](verify.md)) such that, on that same entry:

- one of the principals is exactly `minted_by` (F84);
- the options permit namespace `mintmark/v1`;
- `valid-after` / `valid-before`, if any, contain `minted_at`.

A signature by an allowed key whose entry does not list `minted_by` fails, naming both the
claimed name and the entry's principals.

## Example

```text
mintmark/v1
content_sha256: 06dfdaf5f58a509637565f69805349a33a6d9083ef1e0ae21026b97e37ca0eb5
name: MYAPP_JWT_SECRET
service: myapp
minted_for: app-host-01
rotation: allowed
requester: agent-cloud
requester_id: tok_7Q2mX4pLr9WcK3vN8sYd1B
minted_by: mint-01
request_id: 0b7d6c1e-5a4f-4c2e-9d1b-7e3f2a9c3f2a
minted_at: 2026-12-03T04:05:06Z
comment: Signs login sessions. Changing it logs everyone out.

-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg...
-----END SSH SIGNATURE-----
```

## Checking one by hand (F16)

```bash
r=hosts/app-host-01/secrets/myapp/MYAPP_JWT_SECRET.env.sops.mint
sed '/^$/,$d' "$r" > manifest                  # the signed part
sed '1,/^$/d' "$r" > signature                 # the signature
m=$(sed -n 's/^minted_by: //p' manifest)       # the minter it claims
ssh-keygen -Y verify -f .mintmark/allowed_signers -I "$m" \
  -n mintmark/v1 -s signature < manifest      # checks the claim and the signature together
grep -vE '^sops_age__list_[0-9]+__map_(recipient|enc)=' "${r%.mint}" | sha256sum
# compare with content_sha256 in the manifest
```
