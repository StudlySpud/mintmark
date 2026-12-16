# Contract: health endpoints, readiness and `mintmark minter-status`

## `GET /healthz`

`200`, `text/plain; charset=utf-8`, body `ok\n`, whenever the process serves (N13).

## `GET /readyz`

`200` when every check is `ok`, else `503`; `application/json; charset=utf-8`:

```json
{
  "ready": true,
  "name": "mint-01",
  "checks": {
    "config": "ok",
    "operator_keys": "ok",
    "policy": "ok",
    "recipients": "ok",
    "signing_key": "ok",
    "token_store": "ok"
  },
  "policy": {"path": "/repo/.mintmark/policy.yaml", "serial": 7, "sha256": "…", "signer": "alice"},
  "sops_config": {"path": "/repo/.sops.yaml", "sha256": "…", "signer": "alice"},
  "tls": {"subject": "CN=mint.example.com", "sha256": "…", "not_after": "2027-02-11T00:00:00Z"},
  "audit_file_bytes": 81234,
  "warnings": []
}
```

- `checks` values are `ok` or `failing`; the reasons are only in the log (N14).
- `policy` and `sops_config` are the **loaded** ones (F82); `null` when none is loaded, and
  `sops_config` `null` when no host uses it. `tls` is `null` without TLS.
- `warnings` is always present: a sorted list of fixed codes, empty when all is well.
  `audit_file_large`: `audit.jsonl` over 100,000,000 bytes. `audit_write_failing`: the minter's
  last write to `audit.jsonl` failed; cleared by its next successful write (an admin command's
  write does not clear it). `tls_certificate_expiring`: the
  serving certificate expires within 14 days. A warning never makes the status `503`.
- Monitoring (operator guide): readiness is `[STATUS] == 200`; warnings are a second Gatus
  endpoint on the same URL with `len([BODY].warnings) == 0`. Docker and Komodo show
  `mintmark healthcheck`, which ignores warnings except an expired certificate.

## `mintmark minter-status`

```text
mintmark minter-status --server <url> [--policy <file>] [--sops-config <file>] [--allow-http]
```

- Fetches `<url>/readyz` (10 s timeout), parsed strictly; compares the loaded `policy.sha256` and
  `sops_config.sha256` with the local files' SHA-256 (research R10).
- Output, one line per file, then a verdict:

  ```text
  policy:      up to date (serial 7, sha256 1f2e…)
  .sops.yaml:  OUT OF DATE: minter has 9a8b…, local is 4c3d…
  The minter has not loaded the new .sops.yaml: it still encrypts to the old recipients.
  See the operator guide, "Updating the minter after a re-key".
  ```

- Exit 0 both up to date and ready; 1 any out of date or the minter not ready; 2 usage,
  unreachable or an unparsable answer.
- `http://` only to a loopback host, or with `--allow-http`.

## `mintmark rekey --server <url> [--allow-http]`

After its summary, runs the same check and prints the result inside the closing F82 reminder.
Unreachable: a warning line, exit status of the re-key unchanged.
