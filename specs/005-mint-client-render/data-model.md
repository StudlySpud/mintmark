# Data model: the mint client and the deploy step

Files and records this milestone adds or changes. Exact grammars are in [contracts/](contracts/).

## Host ledger (`/var/lib/mintmark/ledger.json`)

- **Entry**: `kind` (minted | sealed), identity (`name` for minted, `path` for sealed),
  `minted_for`, `service`, `rotation` (minted only), `path`, `content_sha256`, `signed_at`,
  `newest_signed_at` (the newest `signed_at` ever deployed: the rollback high-water mark),
  `status`, `changed_at`, `how`. See [ledger-format.md](contracts/ledger-format.md).
- **Pending acceptance by hand**: identity, `to_sha256`, `accepted_at`; consumed once.
- **Entry states**:

```text
(none) --render: new secret--> present
present --render: same content--> present
present --render: new content, allowed--> present (how: deployed)
present --render: forbidden change or rollback + matching approval--> present (how: approval)
present --render: forbidden change or rollback + pending ledger accept--> present (how: by_hand)
present --render: secret gone from the repository--> absent
absent  --render: matching deletion approval--> retired
absent  --render: same name returns--> judged as a change from the recorded content
retired --render: same name returns--> replaced by a new present entry
present --render: matching deletion approval (secret gone)--> retired
```

- **Lock**: `<ledger>.lock`, exclusive `flock`, holder's PID written for the message.

## Secrets index (`mintmark.index`)

- Lines `(relative path, content hash)`, sorted; owned by the nearest ancestor folder holding one
  ([index-format.md](contracts/index-format.md)).

## Deletion approval (`.mintmark/deleted/<minted_for>/<NAME>.delete`)

- `minted_for`, `name`, `service`, `deleted_sha256`, `reason`, `accepted_by`, `accepted_at`,
  signature `mintmark-delete/v1` ([deletion-approval.md](contracts/deletion-approval.md)).
- Relationships: matches one base receipt (CI) and one ledger entry (host) by `minted_for`,
  `name` and content hash.

## Minted-file seal (`<file>.seal`, first line `mintmark-seal-minted/v1`)

- Receipt fields carried over (`content_sha256`, `name`, `service`, `minted_for`, `rotation`,
  `minted_by`, `minted_at`), `receipt_sha256`, `sealed_by`, `sealed_at`
  ([minted-file-seal.md](contracts/minted-file-seal.md)).
- Identity in CI: `(minted_for, name)` as a receipt; on a host: `name`.

## Pinned key files (host)

- `/etc/mintmark/allowed_signers` (minter keys, added by `trust add`), and
  `/etc/mintmark/operator_signers` (operator keys, `trust add-operator`). Formats unchanged.

## Mint client run (in memory)

- Request (host, service, secrets with type, size, rotation, comment), the response's files,
  the check results, the written paths, the index path. Nothing persisted beyond the files.
