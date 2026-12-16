# Deletion approval format `mintmark-delete/v1` (F47, F73, F83)

The operator's signed approval to delete a `rotation: forbidden` secret, and what CI and the deploy
hosts do with it. *Permanent* (F61).

## Where it lives

`.mintmark/deleted/<minted_for>/<NAME>.delete`, from the repository root. One per deleted
`rotation: forbidden` secret. All deletion approvals are in this one folder.

## Layout and manifest

As an approval (`approval-format.md`): manifest, one empty line, armored signature, nothing after;
UTF-8, LF, at most 8 KiB.

| # | Key | Value |
|---|---|---|
| 0 | (line 1) | exactly `mintmark-delete/v1` |
| 1 | `minted_for` | the deleted secret's receipt's `minted_for`; equals the folder name |
| 2 | `name` | the receipt's `name`; equals the file name before `.delete` |
| 3 | `service` | the receipt's `service` (for the reader) |
| 4 | `deleted_sha256` | the deleted file's content hash at the base |
| 5 | `reason` | approval `reason` rule |
| 6 | `accepted_by` | approval rule (F85) |
| 7 | `accepted_at` | approval rule |

Signature namespace `mintmark-delete/v1`, by an operator key (in CI, the base's; on a host, the
pinned), as for approvals. Operator entries in `allowed_signers` list it in their `namespaces=`
(the list grows to five; operator-signers.md).

## Made by

`mintmark accept <path of the deleted file>` (the file is gone from the working tree and present
at `--base`). Its plan shows the secret, its host, service and rotation, and, for a forbidden
secret, "the data MYAPP_DATA_KEY protects becomes unreadable once it is deleted". A deleted
`rotation: allowed` secret needs none, and `accept` says so and writes nothing.

## What `verify` does with it

- Every `.delete` anywhere must be at its derived path, parse and carry a valid signature
  (check 1, as for approvals).
- With `--base`: a forbidden secret present at the base and gone from the change (not replaced,
  F46) passes only with a `.delete` whose `minted_for`, `name` and `deleted_sha256` match it.
  Summary: approved deletions listed first, with `reason` and `accepted_by`.
- A `.delete` that matches no deletion in the change is inert, not an error, so they may stay.
- `.mintmark/deleted/` is not a trust file: adding or changing a `.delete` is not a change to
  the operator's trust files, so it needs no base-key signature beyond its own.
- Any file under `.mintmark/deleted/` or ending `.delete` that does not parse, or sits anywhere but
  its derived path, fails check 1 (the failure names check `deletion`).

## What `render` does with it

Retires a ledger entry it matches: an absent minted entry this render covers
whose `minted_for`, `name` and content hash match. Output: `<NAME>  retired by its deletion
approval: the name is free`. Removing the file later undoes nothing. A host that never deployed
the repository without the secret still holds the entry as present; reusing the name there is
refused, and the refusal names the deletion approval and `mintmark ledger accept` as the way out.

## Re-signing

`mintmark sign` re-signs it as it re-signs approvals (`--all-approvals` includes them).
