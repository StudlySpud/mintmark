# Health, readiness and `mintmark minter-status`

The minter's two health endpoints (product spec section 7.2, N13 to N16), and the command that
asks a running minter which trust files it has loaded (F82). They take no request slot and count
against no limit; the connection cap and timeouts still bound them. They are for the minter's own
network: a deployment facing the internet forwards only `/v1/*`.

## `GET /healthz`

`200`, `text/plain; charset=utf-8`, body `ok\n`, whenever the process serves (N13).

## `GET /readyz`

Answered from memory, so a monitor may poll it as often as it likes. `200` when every check is
`ok`, else `503`; `application/json; charset=utf-8`:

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

- `checks` values are `ok` or `failing`; the reasons are only in the log (N14). `operator_keys`:
  `operator_signers` holds a key; `policy` and `recipients`: a validly signed policy and
  `.sops.yaml` are in force; `token_store`: the token store can be read. `config` and
  `signing_key` are fatal at startup and kept through a bad reload, so they are `ok` whenever the
  minter answers.
- `policy` and `sops_config` are the **loaded** ones (F82); `null` when none is loaded, and
  `sops_config` `null` when no host uses it. `tls` is `null` without TLS.
- `warnings` is always present: a sorted list of fixed codes, empty when all is well.
  `audit_file_large`: `audit.jsonl` over 100,000,000 bytes. `audit_write_failing`: the minter's
  last write to `audit.jsonl` failed; cleared by its next successful write (an admin command's
  write does not clear it). `tls_certificate_expiring`: the
  serving certificate expires within 14 days. A warning never makes the status `503`.
- Monitoring ([operator guide](../operator-guide.md)): readiness is `[STATUS] == 200`; warnings
  are a second Gatus endpoint on the same URL with `len([BODY].warnings) == 0`. Docker and Komodo
  show `mintmark healthcheck` ([mintmark-config.md](mintmark-config.md)), which ignores warnings
  except an expired certificate.

## `mintmark minter-status`

```text
mintmark minter-status --server <url> [--policy <file>] [--sops-config <file>]
                       [--allow-http] [--ca-file <file>]
```

- `--policy` and `--sops-config` default as the operator commands find them: the flag, then
  `MINTMARK_POLICY`, then the repository's `.mintmark/policy.yaml` and `.sops.yaml`.
- Fetches `<url>/readyz` with a 10 s timeout, sending no token, using no proxy from the
  environment and following no redirect. HTTPS is checked against the system's trusted
  certificates, plus those in `--ca-file` (else `MINTMARK_CA_FILE`), a PEM bundle for a private
  CA that works on every platform (on Linux, `SSL_CERT_FILE` also names a file of them). A CA
  file that cannot be read or holds no certificate is a usage error, before anything is done.
  The answer, at most 64 KiB, is
  parsed strictly: an unknown, missing or mistyped field, trailing data, a malformed hash, a
  check value other than `ok` or `failing`, any text holding a control or unprintable character,
  or a status that disagrees with `ready` is refused.
- Compares the loaded `policy.sha256` and `sops_config.sha256` with the local files' SHA-256.
- Output, one line per file, then a verdict:

  ```text
  policy:      up to date (serial 7, sha256 1f2e…)
  .sops.yaml:  OUT OF DATE: minter has 9a8b…, local is 4c3d…
  The minter has not loaded the new .sops.yaml: it still encrypts to the old recipients.
  See the operator guide, "Updating the minter after a re-key".
  ```

- Exit 0 both up to date and ready; 1 any out of date or the minter not ready; 2 usage,
  unreachable or an unparsable answer.
- `https://` only, or `http://` to a loopback host; `http://` to another machine only with
  `--allow-http` or `MINTMARK_ALLOW_HTTP=1` (the same rule as the mint client; any other value of
  the variable is a usage error), which then prints a one-line warning on every call. The URL may carry a path (a
  proxy's prefix), but no user name, query or fragment.

## `mintmark rekey --server <url> [--allow-http] [--ca-file <file>]`

After its summary, runs the same check and prints each file's line inside the closing F82
reminder, which is left out once the minter has loaded both files. Unreachable: a warning line;
the exit status of the re-key is unchanged. `--allow-http`, `MINTMARK_ALLOW_HTTP` and `--ca-file`
as for `minter-status`; a bad `--ca-file` is a usage error before the re-key starts.
