# `allowed_signers`

The file that lists the minter's public keys and the names they sign under. Operators write it by hand, so every rule is stated here. It is a strict subset of
OpenSSH's format (`ssh-keygen(1)`, ALLOWED SIGNERS): a file this verifier accepts, `ssh-keygen -Y
verify` reads the same way, so the hand check in [receipt-format.md](receipt-format.md) gives the
same answer.

## Where it lives

| Where | Path | Who writes it |
|---|---|---|
| The integrating repository, for CI | `.mintmark/allowed_signers` (read from the base ref with `--base`) | the operator, reviewed through `CODEOWNERS` |
| A deploy host | `/etc/mintmark/allowed_signers`, given with `--allowed-signers` | the operator, with `mintmark trust add` ([operator-commands.md](operator-commands.md)) |

Inside the repository it must be a regular file, not a symlink. At most 1 MiB, UTF-8, LF line
endings.

## Lines

- An empty line, or a line starting `#`, is ignored.
- Every other line is one entry, starting at the first column (no leading space or tab):

  ```text
  <principals> [<options>] <key type> <base64 key> [<comment>]
  ```

  Fields are separated by spaces or tabs; text inside double quotes is one field.

### Principals

Comma-separated minter names, for example `mint-01` or `mint-01,mint-old`. A receipt verifies
only through an entry that lists its `minted_by` exactly. Refused: an empty name, double
quotes, and the pattern characters `*`, `?` and `!` (a pattern would let one entry vouch for any
name).

### Options

Optional, comma-separated, each at most once, each value in double quotes (OpenSSH requires the
quotes):

| Option | Meaning |
|---|---|
| `namespaces="mintmark/v1"` | Signature namespaces the key may sign in; comma-separated, no patterns. If present, it must include `mintmark/v1` for receipts to verify. `signing-key show` prints it |
| `valid-after="<time>"` | The key signs nothing minted before this time |
| `valid-before="<time>"` | The key signs nothing minted after this time; used to retire a key |

`<time>` is `YYYYMMDD`, `YYYYMMDDHHMM` or `YYYYMMDDHHMMSS`, followed by `Z`: always UTC.
OpenSSH reads a time without `Z` in the machine's local time zone, so it is refused here: the
same file must give the same verdict on every host. Both bounds are inclusive and are compared
with the receipt's signed `minted_at`, not the current time. `valid-before` must be later than
`valid-after`.

Refused, naming the line: `cert-authority` (v1 uses no certificates) and any other option.

### Key

The type is one of these; others may be added later, never removed. The base64 key must decode to
a key of that type.

| Type | |
|---|---|
| `ssh-mldsa44-ed25519` | from 1.2.0; post-quantum ML-DSA-44 with Ed25519, both checked. What a new minter makes. About 1,800 characters |
| `ssh-ed25519` | every version |

An older `mintmark` refuses a file holding `ssh-mldsa44-ed25519` (exit 2), so update CI and every
host before adding one. So does one built without ML-DSA (Go before 1.27, or `GOFIPS140=v1.0.0`),
saying so; released binaries have it.

## Retiring and removing a key

- **Retired** (replaced on schedule): add `valid-before="<time>"`. Receipts minted before then
  keep verifying; new ones from that key do not.
- **Stolen or suspected stolen**: remove the line. A thief can sign any `minted_at`, so a
  `valid-before` does not stop them. Every receipt the key signed then fails, so mint each
  `rotation: allowed` file again. A `rotation: forbidden` file it minted is vouched for instead
  with the operator's minted-file seal, `mintmark seal --minted`, before the line's removal is
  merged ([seal-format.md](seal-format.md)).

## Errors

A malformed or refused line stops `verify` with exit 2 ("could not run"), naming the line
number: a trust file the operator wrote wrongly is not a verdict on the change being checked.

## Example

```text
# Minters whose receipts this repository accepts.
mint-01 namespaces="mintmark/v1" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...mint01key
mint-00 namespaces="mintmark/v1",valid-before="20261201000000Z" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...mint00key
```
