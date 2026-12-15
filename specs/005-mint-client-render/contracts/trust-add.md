# Contract: `mintmark trust add` (F58)

Becomes a section of `docs/reference/operator-commands.md`.

```text
mintmark trust add --server <url> --out <file> [--fingerprint <SHA256:...>]
                   [--ca-file <file>] [--allow-http] [--dry-run]
```

1. Server URL rules as the mint client (plain HTTP: research R3). `GET /v1/signing-key`, no
   token, no proxy redirect followed; parse strictly (`name`, `public_key`, `fingerprint`,
   `allowed_signers`; the fingerprint must be the key's, and the line must be exactly
   `<name> namespaces="mintmark/v1" <public_key>`). Anything else: exit 2.
2. Print `name`, key type and fingerprint, and "check these match `mintmark signing-key show` run
   on the minter's own host".
3. `--fingerprint` given: must equal exactly (else exit 1, both shown). Not given: on a terminal,
   the plan and `Proceed? [y/N]` (as the operator commands ask; `y` or `yes` adds, anything else
   is exit 1); otherwise refuse before anything is fetched (exit 2, naming `--fingerprint`).
   `--dry-run` needs neither: it shows the plan and stops.
4. Refuse (exit 1) when the key is already in `--out`, or the name is used by another key there.
5. Append the line atomically (new file 0644, an existing file keeps its mode; its folder must
   exist; a file that does not parse as allowed_signers is never rewritten, exit 2). `--dry-run`
   stops before. The request goes through `HTTPS_PROXY`/`NO_PROXY` like the mint client's.

Exit status as the operator commands: 0 added, 1 refused, 2 could not run.
