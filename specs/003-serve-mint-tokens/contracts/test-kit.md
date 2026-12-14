# Contract: the local test kit in milestone 4

Changes to `docs/reference/test-kit.md` (milestone 3). Everything there stands.

## Additions to what `setup.sh` makes

```text
<dir>/
├── minter/
│   ├── mintmark.yaml        name: mint-01, listen: "127.0.0.1:8787", signing_key_file: …/keys/minter-signing
│   ├── mintmark.compose.yaml the same for the container: listen ":8080", container paths
│   ├── data/                operator_signers (the kit's operator key), tokens.json
│   └── token                the test requester's token (agent-local, hosts: all three), mode 0600
├── compose.yaml             the hardened container entry of section 7.4, built from the repository's Dockerfile
└── minter.sh                start | stop | status | logs for the local process
```

- The token is made by running `mintmark token create`, after the policy is signed: the real
  path (section 14).
- `minter.sh start` runs `mintmark serve --config minter/mintmark.yaml --policy
  repo/.mintmark/policy.yaml --sops-config repo/.sops.yaml --data-dir minter/data` in the background, writes its pid and log
  under `minter/`, and waits until `GET /v1/signing-key` answers (at most 5 s). `stop` sends
  `SIGTERM`.
- `compose.yaml` mounts the same files read-only and `minter/data` read-write, maps
  `127.0.0.1:8787:8080`, and runs as 65532 with `read_only`, `cap_drop: [ALL]`,
  `no-new-privileges` and `ulimits.core: 0`. It needs Docker; the local process does not.
- The policy's `sops_config_file` is `/repo/.sops.yaml`, as the container mounts it; `minter.sh`
  passes `--sops-config repo/.sops.yaml` to the local process.
- Still no minted file or receipt is made by the script.
