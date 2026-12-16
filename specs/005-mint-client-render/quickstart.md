# Quickstart: the mint client and the deploy step

A walk-through, by hand, against the built binary and the local test kit, proving the
milestone end to end. Run from a clean checkout with the tools from `scripts/install-tools.sh`.
Each part says what to expect; a surprise is a failure. Values never appear in any output; only
the rendered `.env` holds them.

## Part 0: setup

`go build -o /tmp/mintmark ./cmd/mintmark`; `examples/local/setup.sh`, then start the kit's
minter (`examples/local/minter.sh start`). Expect `/readyz` ready.

## Part 1: mint with the client (US1)

1. `mintmark mint --list-hosts` and `--list-types` against the kit: hosts with path templates and
   the loaded trust files' hashes and signers; the types.
2. Mint `MYAPP_DATA_KEY` (forbidden) and `MYAPP_JWT_SECRET` (allowed) for `app-host-02/myapp`.
   Expect four files and `hosts/app-host-02/secrets/mintmark.index`; `mintmark verify` passes.
3. Mint again without `--replace`: refused, exit 2, nothing changed. With `--replace` for
   `MYAPP_JWT_SECRET` only: the summary says "replaced".
4. Forget a rotation; use `http://` to a non-loopback address; give a bad type: each exit 2,
   nothing sent, a hint printed.
5. `--json` on success and failure: one JSON document each, exit codes as the contract.

## Part 2: pin keys on a host (US4)

1. `mintmark trust add --server <kit> --out <kit host>/allowed_signers --fingerprint <wrong>`:
   refused, both fingerprints shown. With the fingerprint from `signing-key show`: one line added.
   Again: "already present".
2. `mintmark trust add-operator` for the operator key.

## Part 3: render (US2)

1. `render` without a ledger: exit 2 with the `--init-ledger` hint. With `--init-ledger`: the
   `.env` is written, mode 0600, both names present; `ledger show` lists both entries.
2. Plant a SOPS file with no receipt; edit a receipt's comment; swap a recipient: each refused,
   the `.env` unchanged.
3. Two renders at once (start one under `--lock-timeout 5s` while another holds the lock):
   the second waits, then exits 2 naming the lock.
4. `render --service myapp --include hosts/app-host-02/.env.sops` for a folder per app.

## Part 4: the ledger at the boundary (US3)

1. Re-mint `MYAPP_DATA_KEY` with `--replace` and render (as if CI were bypassed): refused, both
   hashes shown. `mintmark accept` on the workstation, commit the `.accept`, render: passes,
   "rotated (approved)".
2. Restore the previous `MYAPP_JWT_SECRET` from Git history and render: refused as a rollback.
   `mintmark ledger accept --dir ... MYAPP_JWT_SECRET` then render: passes, "accepted by hand".
3. Move the service to `app-host-01` with `mintmark move`, re-mint `MYAPP_DATA_KEY` there, render
   for `app-host-01` with a ledger that saw it: refused (#26).

## Part 5: delete and retire (US6)

1. Delete `MYAPP_DATA_KEY` and run `verify --base main`: fails, naming `mintmark accept`. Run
   `mintmark accept` on the deleted path: the plan says the data becomes unreadable; the
   `.delete` file lands in `.mintmark/deleted/app-host-02/`. `verify --base`: passes, deletion
   listed first.
2. Render: the entry shows `retired`. Mint a new `MYAPP_DATA_KEY`, render: passes as new.
3. On a second ledger that never deployed the deletion, the same new value is refused.
4. Delete the `.delete` file, render: still passes.

## Part 6: vouch after a copied key (US7)

1. Remove the kit minter's key from `allowed_signers` (CI's and the host's): `verify` and `render`
   fail on `MYAPP_DATA_KEY`.
2. `mintmark seal --minted --since <date of the removal> --confirm-sha256 <hash from git log -p>`
   on it (before the removal is committed; the receipt must already be on `main`): `.mint` replaced by
   `.seal`. `verify --base`: "vouched for by the operator". Render: passes; the ledger entry is
   unchanged and still forbidden.

## Part 7: the index (US5)

1. Re-key with `mintmark rekey`: the index is byte-for-byte unchanged.
2. Edit a line of the index: `verify` fails check 11 naming `mintmark index`; run it: passes.

## Part 8: plain HTTP for every client (US9)

`MINTMARK_ALLOW_HTTP=1 mintmark minter-status --server http://<LAN address>`: proceeds with the
warning; `MINTMARK_ALLOW_HTTP=yes`: usage error.

## Part 9: the whole loop (US8)

`examples/local/setup.sh --loop`: mint, verify, render, compose up; the demo app prints each
name "present". Without Docker, it stops after render and says so; CI's image job runs it all.

## Part 10: memory (#33)

`go test -run TestServe_SC004_Performance ./internal/serve -v`: the log line gives the idle total,
working memory and code figures; report them.
