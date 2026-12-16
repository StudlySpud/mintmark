# Contract: changes to `mintmark verify` and the operator commands

Applied to `docs/reference/verify.md` and `operator-commands.md`.

- **Check 11** (index-format.md): new, runs after check 10, in every mode.
- **Check 1** also covers `.delete` files (deletion-approval.md) and minted-file seals.
- **Check 2**: minted-file seals verify against operator keys, namespace
  `mintmark-seal-minted/v1`; deletion approvals with `mintmark-delete/v1`.
- **Check 7 (with `--base`)**: a deleted forbidden secret needs a matching deletion approval
  (deletion-approval.md); a receipt replaced by a minted-file seal is reported, not refused
  (minted-file-seal.md). The Change table gains `approved deletion` and `vouched (receipt
  replaced)`; the JSON `changes[].kind` gains `deleted_approved` and `vouched`. As built, the
  summary labels are `APPROVED DELETION (rotation: forbidden, by <who>: <reason>)` and `VOUCHED FOR
  BY THE OPERATOR (receipt replaced, by <who>)`, both listed first.
- **Check 7 (with `--base`)**, any rotation: new content whose receipt's `minted_at` is before
  the replaced receipt's fails, unless `<file>.accept` approves exactly that change (F83), which
  `mintmark accept` already writes for a rollback; the summary then shows it as an approved
  rotation (FR-038).
- **Summary**: approved deletions first, with reason and operator; unapproved deleted forbidden
  secrets are now a failure rather than a summary line.
- **`accept`** gains the deletion form; **`seal`** gains `--minted`; **`sign`** re-signs
  `.delete` files and minted-file seals; **`move`**, **`edit`**, **`rekey`** update indexes;
  **`index`** is new; **`minter-status`** and **`rekey --server`** honour `MINTMARK_ALLOW_HTTP`
  and `--ca-file` (research R2, R3).
