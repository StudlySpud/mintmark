# Operator signers: files, data directory and key types

Where operator **public** keys are trusted and how each place is read and
written. No private key is ever stored, read or accepted in any of them.

## The three places, one format

| Place | Path | Written by | Read by |
|---|---|---|---|
| Minter's data directory | `<data-dir>/operator_signers` (`--data-dir`, default `/data`) | `mintmark operator-key add/remove` | the minter (milestone 4); `policy check --data-dir`; `operator-key list` |
| Deploy host | `/etc/mintmark/operator_signers` | `mintmark trust add-operator --out …`, by the operator on the host | `verify --operator-signers` and `render` on the host |
| Repository (CI) | `.mintmark/operator_signers` | the operator, by hand or with `trust add-operator --out` | `verify` (default; from the base with `--base`) |

All three are the `allowed_signers` subset of milestone 2
([allowed-signers.md](allowed-signers.md)), parsed by the
same code. Each file is a **trust file**: in the repository it changes only in a change of its
own, merged by the operator; a change to it is never covered by the signed-file exception.

## Entries Mintmark writes

```text
operator namespaces="mintmark-policy/v1,mintmark-sops/v1,mintmark-seal/v1,mintmark-accept/v1,mintmark-delete/v1,mintmark-seal-minted/v1" <key type> <base64> [<comment>]
```

- Principal: `operator` unless `--name <name>` (`^[a-z0-9][a-z0-9.-]{0,62}$`). It is the
  operator's **name**: seals and approvals carry it (`sealed_by`, `accepted_by`) and must
  match it, and the commands print it for the policy's and `.sops.yaml`'s signatures. Give each
  person their own name, and each of one person's keys the same name.
- The `namespaces` option lists the operator namespaces (the deletion approval's `mintmark-delete/v1` and the minted-file seal's `mintmark-seal-minted/v1`), so the entry can never vouch for a
  receipt (`mintmark/v1`), in Mintmark or in a hand check.
- `valid-after` / `valid-before` are added by hand by the operator, for retiring a key.
  Seals and approvals are judged at their signed time; the policy and `.sops.yaml` at the current
  time.

## Key types

Exactly four, wherever an operator key is added or a signature by one is checked:

| Type | Made with |
|---|---|
| `sk-ssh-ed25519@openssh.com` | `ssh-keygen -t ed25519-sk` (recommended) |
| `sk-ecdsa-sha2-nistp256@openssh.com` | `ssh-keygen -t ecdsa-sk`, where the device lacks Ed25519 |
| `ssh-ed25519` | `ssh-keygen -t ed25519` |
| `ssh-mldsa44-ed25519` | `ssh-keygen -t mldsa44-ed25519` (OpenSSH 10.6 or later); from 1.2.0, post-quantum |

A security key stays the recommendation, though none can hold a post-quantum key yet: it cannot be
copied, and each signature needs a touch. An `ssh-mldsa44-ed25519` key is a file. An older `mintmark`, or
one built without ML-DSA, refuses a file listing it: update CI, the minter and every host first.

Any other type is refused. A security-key signature without the user-presence flag is refused. (`ssh-keygen -Y verify`
does not check the flag, so a hand check accepts such a signature; Mintmark is the stricter of
the two.)

## Fingerprints

`SHA256:` followed by the unpadded base64 SHA-256 of the key's wire form, as `ssh-keygen -l`
prints. Used by `operator-key list/remove`, `trust add-operator`'s confirmation and
`verify --signed-by`.

## One key, one kind (invariant 7)

`verify` stops with exit 2 when a key appears both in the minter signers and in the operator
signers it is using, naming the fingerprint. `operator-key add` and `trust add-operator` cannot
see the other file, so this check sits in `verify`; the runbooks say to keep the kinds apart.

## Writing rules

- Atomic: written to a temporary file in the same directory, synced, renamed over the old one.
  Mode `0644` for a new file; an existing file keeps its mode.
- Every existing line is kept byte for byte; an entry is appended or removed whole.
- A file the parser rejects is never rewritten: the command fails naming the line.
- Adding a key already present (same key, whatever the comment) changes nothing and says so.
- Input refused without echoing it: anything containing `PRIVATE KEY` or starting `-----BEGIN`,
  more than one line, more than one key, an options field, or an unknown type.
