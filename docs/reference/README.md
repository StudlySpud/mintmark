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
| [verify.md](verify.md) | `mintmark verify`: flags, checks in order, exit codes, text and JSON output. | Milestone 2 |
