# Contract: `mintmark serve` and `mintmark.yaml` in milestone 5

Changes to `docs/reference/mintmark-config.md`. Everything there stands unless changed here.

## File grammar

| Key | Change |
|---|---|
| `trusted_proxies` | Acts now. Each entry additionally: an IPv4 prefix length of at least 8, an IPv6 prefix length of at least 16; an IPv4-mapped IPv6 prefix is judged as its IPv4 prefix. Else: `mintmark.yaml line N: trusted_proxies: <prefix> trusts nearly every address; list your proxies' own addresses (at most /8 for IPv4, /16 for IPv6)`. The prefix is the operator's own configuration, not a secret, so it is named. |
| `tls` | Acts now: `cert_file`, `key_file`, both absolute paths. No longer refused. |
| `limits` | Acts now (research R2). |

No new keys. There is no path-prefix key (N22).

## Startup, changes

- Step 3: `tls` is no longer refused.
- New step 5a, when `tls` is set: `key_file`'s mode has group or other bits → fatal, naming the
  file and mode, before it is opened; the pair fails to load, does not match, or the certificate
  has expired → fatal, naming the file and the cause. Success: log `tls_loaded` with `subject`,
  `sha256`, `not_after`.
- Step 6: with `tls`, the listener serves TLS only.

## Reload (F30)

Every 30 s and on `SIGHUP`, as research R4. Log and audit events in
[audit-log.md](audit-log.md): `config_reload` (with `outcome` `applied`, `refused` or
`needs_restart`), `tls_reloaded`, `tls_reload_refused`, `policy_rejected`.

`SIGHUP` no longer has Go's default effect (exit); `SIGTERM` and `SIGINT` keep milestone 4's
graceful stop.

## Fixed limits

Research R3's table is the reference's new *Limits* section, with the three rate limits.

## `mintmark healthcheck`

```text
mintmark healthcheck [--config <file>] [--timeout <duration>]
```

Defaults: `--config` as `serve`; `--timeout` 5s (at most 60s). Exit 0 ready, 1 not ready or
unreachable, 2 usage. Prints one line: `ready`, `not ready: <failing checks>`, or
`unreachable: <cause>`. With `tls`, it trusts exactly `cert_file`'s certificate and is
`unreachable` once that certificate has expired (phase 7 review M1). Research R8.
