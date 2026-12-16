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
mintmark seal --minted --since <date> [--confirm-sha256 <hash>] [--base <ref>] [--repo] [--key]
              [--operator-signers] [--dry-run] <file>
```

Requires `<file>.mint` to exist and parse, and its signature to verify against the minter keys in
`.mintmark/allowed_signers` as committed at the base (`--base`, default `refs/heads/main`, the local branch `main` by its full name, which no tag can stand in for, as `accept`),
`valid-before` ignored (phase 8 review M2, re-review R1): the copied key is still the one that
signed the genuine receipts, and reading the base lets the operator remove its line in the working
tree first; never the checked-out change, which may add its own key (invariant 7). A receipt no
minter key at the base signed is refused (exit 1), nothing written. The output names the minter and the key's fingerprint.

`--since` (required; a date `YYYY-MM-DD`, meaning its start in the local time zone, or an RFC 3339
time with a zone; a time after now is a usage error, exit 2) is when the key may have been copied
(phase 8 review J1, the operator's choice B; re-review R2, L1). The command finds the earliest
commit on the base's first-parent chain that brought in a file with exactly the receipt's bytes
(`git log --first-parent --diff-merges=first-parent --find-object`), so the date is when the receipt
reached the base (the merge), not what a side branch's commits claim (re-review R1). It prints that
commit's hash, committer date and committer name, labelled unverified (re-review L2), and refuses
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
`main`) is refused as ambiguous, exit 2, here as in `accept` and `verify --base` (re-review 2,
N1/N2); a full name such as `refs/heads/main` is not. Git itself judges (`rev-parse --symbolic-full-name`
with `core.warnAmbiguousRefs`), so a case-only twin on a case-insensitive filesystem or a file
`$GIT_DIR/main` is caught too; the default base is `refs/heads/main` (re-review 3, P1-P3). A short name must
resolve to one branch or remote-tracking branch; a tag is named in full (re-review 4, L1). When a
local branch base is not the same commit as its upstream (or `refs/remotes/origin/<branch>`) as last
fetched, `seal --minted` and `accept` print a warning to stderr, naming both refs and the commits
only on each side, and go on: offline, never blocking (re-review J1, the operator's choice).

As built: the hash given with `--confirm-sha256` is the confirmation, so no prompt follows; a
wrong hash is exit 1; `--yes` without `--confirm-sha256` is exit 2 (the hash is what is
confirmed); no hash and no terminal is exit 2; `--dry-run` shows the plan. The seal is written
before the receipt is removed, so an interrupted run leaves both (check 1 names it) and running
the command again finishes. The secrets index is not touched (it lists files, not their receipts).

## What `verify` and `render` do with it

- Treated as a minted secret, with the seal's fields standing for the receipt's (checks 6, 7, 9,
  the summary); signature against operator keys (check 2).
- With `--base`: a receipt at the base replaced at the same path by a minted-file seal with equal
  `name`, `service`, `minted_for`, `rotation`, `minted_at` and content, signed by a base operator
  key, is reported "vouched for by the operator (receipt replaced)": not a rotation or deletion.
  A minted-file seal whose identity or rotation differs from the receipt it replaces fails.
- With `--base`, a minted-file seal passes only (a) in place of the base receipt at the same path
  that it stands for, or (b) where the base holds the same minted-file seal (same record: moved,
  re-keyed or re-signed since). Any other minted-file seal (a new file, new content, a move and a
  vouch in one change) fails check 7: "replaces no receipt" (phase 8 review M1).
- Later changes to it are judged exactly as for a minted secret with that rotation (F46, F83).
- On a host: a `minted` ledger entry, same identity, `signed_at` = `minted_at`.

`sign` re-signs it as a seal (`--all-seals` includes it; a seal whose signature no trusted key
made is refused, as for seals). `move` and `rekey` handle it as they handle a receipt: it moves with
its file unchanged and survives a re-key (F65). The rest, as built:

- Plain `mintmark seal` refuses a file with a minted-file seal (it would drop the rotation), and
  `mintmark edit` refuses it as a minted file.
- `mintmark accept` reads a minted-file seal where it reads a receipt, at the base and in the
  change, so a later rotation or a deletion of a vouched-for forbidden secret is approved as usual.
- `mintmark mint --replace` removes the replaced file's minted-file seal, so the new receipt stands
  alone; a hand-written file's seal is never touched.
- Summary line: `VOUCHED FOR BY THE OPERATOR (receipt replaced, by <sealed_by>)`, listed first;
  JSON `kind: "vouched"` with `approval: {"reason":"","accepted_by":<sealed_by>,"accepted_at":<sealed_at>}`.
  A consumer tells a vouch from an approval by `kind`, never by `approval` being non-null: both
  carry one (phase 8 review I1).
- `verify --signed-by` lists it as a `seal` (and deletion approvals as `approval`).
- Operator `allowed_signers` entries list `mintmark-seal-minted/v1` in their namespaces.
