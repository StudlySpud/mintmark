# Contract: test kit changes (examples/local, internal/testkit)

Becomes part of `docs/reference/test-kit.md`.

## `examples/local/`

- `setup.sh` gains `--loop`: after the usual setup, runs `loop.sh`.
- `loop.sh`: makes `kit/host/age.key` (a throwaway post-quantum host key, added to the kit's
  `.sops.yaml` and policy for `app-host-02`, signed as the kit already signs), pins the kit
  minter's key with `mintmark trust add --fingerprint` and the operator key with `trust
  add-operator` into `kit/host/etc/`; mints two secrets (one forbidden, one allowed) with
  `mintmark mint`; runs `mintmark verify`; runs `mintmark render --init-ledger` with the kit's
  pinned files and `kit/host/ledger.json`; then `docker compose -f loop-compose.yaml up`, whose
  demo service (busybox, pinned by digest) prints `MYAPP_JWT_SECRET present` for each expected
  name and exits 0, or exits 1 naming the first missing. Without Docker it stops after `render`
  and prints "compose up skipped: docker not found".
- Each step prints one line; any failure stops the loop with the step named.

## `internal/testkit`

- `MintClient(t, dir, env, args...)`: runs `mintmark mint` through `RunEnv`, with the leak scan
  (named so because `Mint` already writes a receipt by hand).
- `Render(t, dir, opts)`: runs `mintmark render` with throwaway pinned files and ledger, and
  `SOPS_AGE_KEY_FILE` set to a throwaway host key; leak scan includes the `.env` path's
  neighbours, the ledger and all output; the `.env` itself is the one place values may appear.
- `HostKeys(t)`: a throwaway host age key, its recipient, and pinned files.
- Fixtures for deletion approvals and minted-file seals.

## CI

The `image` job runs `setup.sh --loop` against the built image, including `compose up`.
