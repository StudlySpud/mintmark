# Contract: #40 and #41

## #40: unused hand acceptances are dropped

During `render`, after the lock is taken and the secrets in scope are read: for each
`accepted_by_hand` item whose identity is in scope, if no secret in scope has that identity, or
its content's SHA-256 is not `to_sha256`, the item is removed. The summary prints
`dropped an unused hand acceptance for <NAME> (accepted <time>)`; JSON adds
`"dropped_acceptances": [{"identity": ..., "accepted_at": ...}]`. The ledger is saved as usual. Items
outside the render's scope (`--service`/`--include`) are untouched. `ledger show` lists only what
remains. (As built: `render` has no dry run, and `ledger accept --dry-run` drops nothing, so no
dry-run case exists.)

## #41: mint refuses an identity that already exists

Step 2a of `mint` (after step 2, before anything is sent): read every receipt in the checkout
(the files `verify` would read). For each requested name N on host H, if a receipt has
`minted_for = H` and `name = N`, and the request is not `--replace` with that receipt's secret file
among its targets: exit 2, nothing sent,

```text
mintmark mint: MYAPP_DATA_KEY already exists for app-host-01 in hosts/app-host-02/myapp/myapp.env.sops (moved there)
  hint: choose a new name and map it in compose: see docs/operator-guide.md, "Reusing a name a secret moved away from"
```

JSON: `{"result":"invalid","failure":{"check":"identity_exists","path":...,"name":...}}`. (As built,
in mint's own JSON shape: `{"result":"invalid","error":{"code":"identity_exists","detail":...,"hint":...,"path":...,"name":...}}`.
The file the request itself writes stays the existing "already exists" check's: refused without
`--replace`, "would replace" in a dry run. A dry run is refused like a mint.) Receipts that
cannot be parsed are left to `verify` (not an error here).
