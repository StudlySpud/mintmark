# Contract: the local test kit in milestone 5

Changes to `docs/reference/test-kit.md`. Everything there stands.

- `setup.sh --tls`: makes `minter/tls/ca.crt`, `minter/tls/server.crt` and `server.key` (mode
  0600) for `localhost` and `127.0.0.1` with `openssl`, adds `tls:` to `minter/mintmark.yaml`,
  and prints `curl --cacert minter/tls/ca.crt https://127.0.0.1:8787/readyz`. Without `--tls`,
  nothing changes.
- `minter.sh renew`: writes a new server certificate and key over the old files (same CA), for
  walking the renewal; with no `--tls` kit it says so and exits 1.
- `minter.sh reload`: sends `SIGHUP` to the local minter.
- `minter.sh start` waits on `GET /healthz` instead of `/v1/signing-key`, and reports `/readyz`.
- The kit's `compose.yaml` gains the `healthcheck` of section 7.4.
