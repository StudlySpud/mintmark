# Seal format `mintmark-seal/v1`

The exact grammar of a `.seal`: the operator's signed approval of one hand-written
ciphertext. Once a seal in this format exists, this grammar never changes; a new format gets a
new version line. `mintmark seal`, `edit`, `rekey`, `move` and `sign` write exactly this;
`verify` and `render` accept exactly this.

## Which files are sealed

A **sealed file** is a SOPS file (milestone 2's detection) with a `<file>.seal` beside it and no
`<file>.mint`. Any format: dotenv (`.env.sops`, `*.env.sops`), YAML, JSON, INI or binary.

A seal says that the operator approved these exact bytes, not that every value in them is encrypted. In
YAML, JSON and INI, SOPS leaves a value under a key ending `_unencrypted` readable. The seal covers it
like the rest, so changing it afterwards fails `content-hash`.

## Layout

As a receipt ([receipt-format.md](receipt-format.md)):
manifest, one empty line, armored signature over the manifest bytes, nothing after it. UTF-8,
LF only, at most 64 KiB.

## Manifest

Line 1 is exactly `mintmark-seal/v1`. Then, in this order, `<key>: <value>`:

| # | Key | Required | Value |
|---|---|---|---|
| 1 | `content_sha256` | yes | 64 lowercase hex characters: for a dotenv file, its content hash as for a receipt ([secret-file.md](secret-file.md)); for any other format, the SHA-256 of the whole file |
| 2 | `names` | dotenv only | the file's variable names, sorted by byte value, separated by `,` with no spaces, no duplicates, 1 to 1,024 names, each `^[A-Za-z_][A-Za-z0-9_]{0,127}$` and not starting `sops_` |
| 3 | `sealed_by` | yes | the operator's name, `^[a-z0-9][a-z0-9.-]{0,62}$`: a principal of the signing key's entry in the operator signers |
| 4 | `sealed_at` | yes | `YYYY-MM-DDTHH:MM:SSZ`, UTC, a real date and time |

`names` is present exactly when the sealed file is a dotenv file; present for another format, or
absent for a dotenv file, fails. Any other key, a missing or repeated key, keys out of order, a
value outside its rule, a tab or any control character fails the seal.

## Signature

Namespace **`mintmark-seal/v1`**, hash `sha512`, key of type `ssh-ed25519`,
`sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`, from the **operator
signers** in use, never the minter's `allowed_signers`. The entry's options must permit the
namespace, its principals must include `sealed_by`, and its `valid-after`/`valid-before`,
if any, must contain `sealed_at`. A mismatch names both the claimed name and the entry's
principals. A security-key signature must have the user-presence flag set.

## What `verify` checks for a sealed file

Verify's checks ([verify.md](verify.md)) `pairing`, `signature` (this signature), `content-hash`
(`content_sha256`), `recipients` (read for non-dotenv formats from the format's SOPS metadata),
`names` (equal the file's variable names) and `line-endings` (LF); for a dotenv file also `parse`
(strict parsing, with encrypted comment lines allowed) and `duplicates` (no name on two files of
one host).

## Re-signing

`mintmark sign` re-signs a seal by replacing its signature. The manifest, `sealed_at` included,
is unchanged, except `sealed_by`, which becomes the new key's name when that differs
. It refuses a seal whose current signature does not verify, and refuses to sign when
the new key's entry would not accept the signature at `sealed_at` (its validity or namespaces).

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

## Checking one by hand

```bash
s=hosts/app-host-02/.env.sops.seal
sed '/^$/,$d' "$s" > manifest
sed '1,/^$/d' "$s" > signature
ssh-keygen -Y verify -f .mintmark/operator_signers -I "$(sed -n 's/^sealed_by: //p' manifest)" \
  -n mintmark-seal/v1 -s signature < manifest
grep -vE '^sops_age__list_[0-9]+__map_(recipient|enc)=' "${s%.seal}" | sha256sum   # dotenv
sha256sum "${s%.seal}"                                                           # other formats
```

## Minted-file seal `mintmark-seal-minted/v1`

The operator's seal for a minted file whose receipt can no longer be trusted, because the
minter's signing key may have been copied. *Permanent*.

### Where it lives

`<file>.seal`, replacing `<file>.mint`. A file has exactly one of the two (check 1).

### Manifest

| # | Key | Value |
|---|---|---|
| 0 | (line 1) | exactly `mintmark-seal-minted/v1` |
| 1 | `content_sha256` | as the receipt's ([secret-file.md](secret-file.md)) |
| 2 | `name` | from the receipt |
| 3 | `service` | from the receipt |
| 4 | `minted_for` | from the receipt |
| 5 | `rotation` | from the receipt |
| 6 | `minted_by` | from the receipt (the minter whose key may have been copied) |
| 7 | `minted_at` | from the receipt |
| 8 | `receipt_sha256` | SHA-256 of the replaced `.mint` file's bytes |
| 9 | `sealed_by` | seal rule |
| 10 | `sealed_at` | seal rule |

Signature namespace `mintmark-seal-minted/v1`, by an operator key, as for seals.

### Made by

```text
mintmark seal --minted --since <date> [--confirm-sha256 <hash>] [--base <ref>] [--repo] [--key]
              [--operator-signers] [--dry-run] <file>
```

Requires `<file>.mint` to exist and parse, and its signature to verify against the minter keys in
`.mintmark/allowed_signers` as committed at the base (`--base`, default `refs/heads/main`, the local branch `main` by its full name, which no tag can stand in for, as `accept`),
`valid-before` ignored: the copied key is still the one that
signed the genuine receipts, and reading the base lets the operator remove its line in the working
tree first; never the checked-out change, which may add its own key (invariant 7). A receipt no
minter key at the base signed is refused (exit 1), nothing written. The output names the minter and the key's fingerprint.

`--since` (required; a date `YYYY-MM-DD`, meaning its start in the local time zone, or an RFC 3339
time with a zone; a time after now is a usage error, exit 2) is when the key may have been copied
. The command finds the earliest
commit on the base's first-parent chain that brought in a file with exactly the receipt's bytes
(`git log --first-parent --diff-merges=first-parent --find-object`), so the date is when the receipt
reached the base (the merge), not what a side branch's commits claim. It prints that
commit's hash, committer date and committer name, labelled unverified, and refuses
(exit 1, nothing written) a receipt that reached the base on or after `--since`, or is not in its
history at all, since the copied key could have made it. This relies on the base taking changes only
through merges and never being rewritten, which branch rules give; a shallow clone makes receipts
look newer and so fails safe. The refusal lists the ways forward: restore a version from before
`--since` with a rollback approval, merge, then vouch; check a host's ledger for the live content
hash; as a last resort rotate for real. Shows the file's content hash, the receipt's
`content_sha256` (they must be equal, else exit 1) and its details, and says "compare this hash with
a record from before the key may have been copied: the receipt in Git history (`git log -p -- <file>.mint`) or a host's ledger (`mintmark ledger show`)". Writes only when `--confirm-sha256`
equals the hash, or on a terminal after `Proceed? [y/N]`; without either, refuses. Then removes
`<file>.mint`, writes `<file>.seal`, runs the closing `verify`.

A base given by a short name that more than one ref answers to (a tag `main` beside the branch
`main`) is refused as ambiguous, exit 2, here as in `accept` and `verify --base`; a full name such as `refs/heads/main` is not. Git itself judges (`rev-parse --symbolic-full-name`
with `core.warnAmbiguousRefs`), so a case-only twin on a case-insensitive filesystem or a file
`$GIT_DIR/main` is caught too; the default base is `refs/heads/main`. A short name must
resolve to one branch or remote-tracking branch; a tag is named in full. When a
local branch base is not the same commit as its upstream (or `refs/remotes/origin/<branch>`) as last
fetched, `seal --minted` and `accept` print a warning to stderr, naming both refs and the commits
only on each side, and go on: offline, never blocking.

As built: the hash given with `--confirm-sha256` is the confirmation, so no prompt follows; a
wrong hash is exit 1; `--yes` without `--confirm-sha256` is exit 2 (the hash is what is
confirmed); no hash and no terminal is exit 2; `--dry-run` shows the plan. The seal is written
before the receipt is removed, so an interrupted run leaves both (check 1 names it) and running
the command again finishes. The secrets index is not touched (it lists files, not their receipts).

### What `verify` and `render` do with it

- Treated as a minted secret, with the seal's fields standing for the receipt's (checks 6, 7, 9,
  the summary); signature against operator keys (check 2).
- With `--base`: a receipt at the base replaced at the same path by a minted-file seal with equal
  `name`, `service`, `minted_for`, `rotation`, `minted_at` and content, signed by a base operator
  key, is reported "vouched for by the operator (receipt replaced)": not a rotation or deletion.
  A minted-file seal whose identity or rotation differs from the receipt it replaces fails.
- With `--base`, a minted-file seal passes only (a) in place of the base receipt at the same path
  that it stands for, or (b) where the base holds the same minted-file seal (same record: moved,
  re-keyed or re-signed since). Any other minted-file seal (a new file, new content, a move and a
  vouch in one change) fails check 7: "replaces no receipt".
- Later changes to it are judged exactly as for a minted secret with that rotation.
- On a host: a `minted` ledger entry, same identity, `signed_at` = `minted_at`.

`sign` re-signs it as a seal (`--all-seals` includes it; a seal whose signature no trusted key
made is refused, as for seals). `move` and `rekey` handle it as they handle a receipt: it moves with
its file unchanged and survives a re-key. The rest, as built:

- Plain `mintmark seal` refuses a file with a minted-file seal (it would drop the rotation), and
  `mintmark edit` refuses it as a minted file.
- `mintmark accept` reads a minted-file seal where it reads a receipt, at the base and in the
  change, so a later rotation or a deletion of a vouched-for forbidden secret is approved as usual.
- `mintmark mint --replace` removes the replaced file's minted-file seal, so the new receipt stands
  alone; a hand-written file's seal is never touched.
- Summary line: `VOUCHED FOR BY THE OPERATOR (receipt replaced, by <sealed_by>)`, listed first;
  JSON `kind: "vouched"` with `approval: {"reason":"","accepted_by":<sealed_by>,"accepted_at":<sealed_at>}`.
  A consumer tells a vouch from an approval by `kind`, never by `approval` being non-null: both
  carry one.
- `verify --signed-by` lists it as a `seal` (and deletion approvals as `approval`).
- Operator `allowed_signers` entries list `mintmark-seal-minted/v1` in their namespaces.
