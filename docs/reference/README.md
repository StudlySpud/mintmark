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
| [verify.md](verify.md) | `mintmark verify`: flags, checks in order, exit codes, text and JSON output, and `--signed-by`. | Milestone 2, extended in 3 |
| [policy-format.md](policy-format.md) | The operator-signed policy: keys, defaults, limits, the path template, its checks, order (`serial`) and signature. | Milestone 3, extended in 4 |
| [seal-format.md](seal-format.md) | The `mintmark-seal/v1` seal of a hand-written secret file, and how to check one by hand. *Permanent.* | Milestone 3 |
| [approval-format.md](approval-format.md) | The `mintmark-accept/v1` approval of a deliberate forbidden change or rollback. *Permanent.* | Milestone 3 |
| [operator-signers.md](operator-signers.md) | The operator signers file: entries, key types, namespaces and how it is written. | Milestone 3 |
| [operator-commands.md](operator-commands.md) | The operator's commands: `policy check`, `sign`, `seal`, `accept`, `edit`, `rekey`, `move`, `operator-key`, `trust add-operator`. | Milestone 3 |
| [mint-api.md](mint-api.md) | The minter's HTTP API: `POST /v1/mint` in processing order, dry run, `GET /v1/signing-key`, errors. | Milestone 4 |
| [mintmark-config.md](mintmark-config.md) | `mintmark serve` and `mintmark.yaml`: keys, startup checks, data directory, log events, `signing-key show`. | Milestone 4 |
| [token-commands.md](token-commands.md) | `mintmark token create`, `list`, `rotate`, `revoke` and the token store. | Milestone 4 |
| [test-kit.md](test-kit.md) | The local test kit, `examples/local/setup.sh`, with its minter as a local process and in a container. | Milestone 3, extended in 4 |
