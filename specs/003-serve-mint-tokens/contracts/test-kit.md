# Contract: the local test kit in milestone 4

Changes to `docs/reference/test-kit.md` (milestone 3). Everything there stands.

## Additions to what `setup.sh` makes

```text
<dir>/
├── minter/
│   ├── mintmark.yaml          name: mint-01, repository: local/infra, listen: "127.0.0.1:8787", signing_key_file: …/keys/minter-signing
│   ├── mintmark.compose.yaml  name: mint-02, repository: local/infra, listen: ":8080" (the container's minter)
│   ├── data/                  mode 0700: operator_signers (the kit's operator key), tokens.json
│   ├── token                  the local minter's token (agent-local, hosts: all three), mode 0600
│   └── container-token        made by `container.sh up` on first run, mode 0600
├── compose.yaml               the hardened container entry of section 7.4, built from the repository's Dockerfile
├── minter.sh                  start | stop | status | logs for the local process
└── container.sh               up | down | reset | status | logs for the container
```

- The token is made by running `mintmark token create`, after the policy is signed: the real
  path (section 14).
- `minter.sh start` runs `mintmark serve --config minter/mintmark.yaml --policy
  repo/.mintmark/policy.yaml --sops-config repo/.sops.yaml --data-dir minter/data` in the
  background, writes its pid and log under `minter/`, and waits until `GET /v1/signing-key`
  answers (at most 5 s), then reports whether it is ready. `stop` sends `SIGTERM`.
- `compose.yaml` mounts `minter/mintmark.compose.yaml` and the kit's repository read-only, and
  keeps `/data` in a named volume: the container's user 65532 cannot read the kit user's files,
  so a bind mount of `minter/data` would not work without changing their owner. It maps
  `127.0.0.1:8788:8080` (so both minters can run at once), and runs as 65532 with `read_only`,
  a `tmpfs` at `/tmp` (16m, `noexec`), `cap_drop: [ALL]`, `no-new-privileges`,
  `ulimits.core: 0`, and `mem_limit` equal to `memswap_limit` (256m, no swap). It needs Docker;
  the local process does not.
- `container.sh up` builds the image, and on first run trusts the operator key and issues a
  token through `docker compose run`, the way the operator guide does it, then starts the
  container and pins its generated signing key in the repository's
  `.mintmark/allowed_signers` with a commit on `main` (it refuses to pin from another
  branch). `reset` removes the container and its volume.
- `compose.yaml` carries a project name of its own (`mintmark-kit-<8 hex>`), so each kit's
  volume is its own; `setup.sh --fresh` resets the old kit's container and stops its minter
  before deleting it. `minter.sh start` and `container.sh up` refuse when something already
  answers on their port.
- The policy's `sops_config_file` is `/repo/.sops.yaml`, as the container mounts it; `minter.sh`
  passes `--sops-config repo/.sops.yaml` to the local process.
- Still no minted file or receipt is made by the script.
