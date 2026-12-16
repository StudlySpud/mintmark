# Reference

The exact formats and interfaces of Mintmark as built, one file each. The product spec
([docs/product-spec.md](../product-spec.md)) says why; these say precisely what. Requirement
numbers (F14, N3, ...) refer to the product spec.

Each milestone adds the contracts it shipped when it merges (product spec section 14). The formats
marked *permanent* never change once files in that format exist: a new version is added beside
them instead (F61).

| Document | What it covers | Since |
|---|---|---|
| [receipt-format.md](receipt-format.md) | The `mintmark/v1` receipt: fields, signature, and how to check one by hand. *Permanent.* | Milestone 2 |
| [secret-file.md](secret-file.md) | How a minted dotenv secret file is parsed strictly, and what its content hash covers. *Permanent.* | Milestone 2 |
| [allowed-signers.md](allowed-signers.md) | The `allowed_signers` file of minter keys and names, as operators write it. | Milestone 2 |
| [verify.md](verify.md) | `mintmark verify`: flags, checks in order (check 11, the index, from milestone 6), exit codes, text and JSON output, and `--signed-by`. | Milestone 2, extended in 3 and 6 |
| [policy-format.md](policy-format.md) | The operator-signed policy: keys, defaults, limits, the path template, its checks, order (`serial`) and signature. | Milestone 3, extended in 4 |
| [seal-format.md](seal-format.md) | The `mintmark-seal/v1` seal of a hand-written secret file, the `mintmark-seal-minted/v1` minted-file seal, and how to check one by hand. *Permanent.* | Milestone 3, extended in 6 |
| [approval-format.md](approval-format.md) | The `mintmark-accept/v1` approval of a deliberate forbidden change or rollback. *Permanent.* | Milestone 3 |
| [operator-signers.md](operator-signers.md) | The operator signers file: entries, key types, namespaces and how it is written. | Milestone 3 |
| [operator-commands.md](operator-commands.md) | The operator's commands: `policy check`, `sign`, `seal`, `accept`, `edit`, `rekey`, `move`, `operator-key`, `trust add-operator`, `trust add`, `index`, `accept`'s deletion form and `seal --minted`. | Milestone 3, extended in 6 |
| [mint-api.md](mint-api.md) | The minter's HTTP API: limits and request order, `POST /v1/mint`, dry run, `GET /v1/hosts`, `/v1/types`, `/v1/signing-key`, `/v1/openapi.json`, errors. | Milestone 4, extended in 5 |
| [mintmark-config.md](mintmark-config.md) | `mintmark serve` and `mintmark.yaml`: keys, startup checks, native TLS, reload, data directory, log events, `healthcheck`, `signing-key show`. | Milestone 4, extended in 5 |
| [health-and-status.md](health-and-status.md) | `GET /healthz`, `GET /readyz` with its checks and warnings, `mintmark minter-status` and `rekey --server`. | Milestone 5 |
| [audit-log.md](audit-log.md) | The log, `audit.jsonl` and `attempts.jsonl`: which event goes where, their shapes, rotation and write failures. | Milestone 5 |
| [token-commands.md](token-commands.md) | `mintmark token create`, `list`, `rotate`, `revoke` and the token store. | Milestone 4 |
| [mint-client.md](mint-client.md) | The agent's client, `mintmark mint`: flags, environment, checks before writing, exit codes, text and JSON output. | Milestone 6 |
| [render.md](render.md) | The deploy step, `mintmark render`, and the break glass `ledger accept` and `ledger show`. | Milestone 6 |
| [ledger-format.md](ledger-format.md) | The host ledger, `ledger.json`: entries, pending acceptances, lock, `--init-ledger`. | Milestone 6 |
| [index-format.md](index-format.md) | The secrets index, `mintmark.index`, and check 11. | Milestone 6 |
| [deletion-approval-format.md](deletion-approval-format.md) | The `mintmark-delete/v1` approval to delete a forbidden secret. *Permanent.* | Milestone 6 |
| [version.md](version.md) | `mintmark version` and `--version`: what each kind of build reports. | Milestone 7 |
| [test-kit.md](test-kit.md) | The local test kit, `examples/local/setup.sh`, with its minter as a local process and in a container, optionally with native TLS, and the whole loop (`--loop`). | Milestone 3, extended in 4, 5 and 6 |
