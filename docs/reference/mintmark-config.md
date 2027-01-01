# `mintmark serve` and `mintmark.yaml`

The minter's command, configuration file, startup checks, reload, data directory and log
and `mintmark healthcheck`. Its HTTP
API and limits are in [mint-api.md](mint-api.md); the health endpoints and `minter-status` in
[health-and-status.md](health-and-status.md); the log, audit and attempts files in
[audit-log.md](audit-log.md); the token commands and store in [token-commands.md](token-commands.md).

## Command

```text
mintmark serve [--config <file>] [--policy <file>] [--sops-config <file>] [--data-dir <dir>]
```

- `--config`: default `$MINTMARK_CONFIG`, else `/config/mintmark.yaml`.
- `--policy`: default `/config/policy.yaml`; its signature is `<policy>.sig`. The reference
  compose entry ([install/minter.md](../install/minter.md)) mounts the repository at `/repo` and passes
  `--policy /repo/.mintmark/policy.yaml`. (`MINTMARK_POLICY`
  is a workstation variable, and `serve` does not read it.)
- `--data-dir`: default `/data`.
- `--sops-config`: default the policy's `sops_config_file`; its signature is `<file>.sig`. The
  override is safe because `.sops.yaml` is bound to the policy by its hash: a different
  file fails to load. It lets the same signed policy serve both the container (`/repo/.sops.yaml`)
  and a local process.

## File grammar

UTF-8, LF only, at most 64 KiB, one YAML document, with the policy's refusals (anchors, aliases,
merge keys, tags, duplicate keys). Exactly these keys:

| Key | Required | Type | Default | Rule | On reload |
|---|---|---|---|---|---|
| `name` | yes | string | | `^[a-z0-9][a-z0-9.-]{0,62}$` | needs a restart |
| `repository` | yes | string | | the repository whose signed policy this minter serves, as in the policy's `repository` ([policy-format.md](policy-format.md)); a policy naming another is refused as not validly signed | needs a restart |
| `listen` | no | string | `":8080"` | `host:port`, port 1 to 65535; host empty, an IP literal or `localhost` | needs a restart |
| `signing_key_file` | no | string | (generated in data dir) | absolute path; `<path>.pub` must exist | needs a restart |
| `signing_key_type` | no | string | `mldsa44-ed25519` | the type of key to generate, as `ssh-keygen -t` names it: `mldsa44-ed25519` (post-quantum) or `ed25519`. Only for a key that does not exist yet: an existing one is kept, whatever its type. Refused beside `signing_key_file` | needs a restart |
| `trusted_proxies` | no | list of CIDR | `[]` | 0 to 64, valid CIDRs, no duplicates; each IPv4 prefix /8 or longer, each IPv6 prefix /16 or longer (an IPv4-mapped IPv6 prefix is judged as IPv4) | applied |
| `tls` | no | mapping | | `cert_file`, `key_file`, both absolute paths | paths applied; adding or removing `tls` needs a restart |
| `limits` | no | mapping | see below | positive integers ≤ 1,000,000 | applied |
| `log` | no | mapping | `{level: info}` | `level`: `debug`, `info`, `warn`, `error` | applied |

`limits` keys: `per_token_per_minute` (30), `global_per_minute` (120),
`auth_failures_per_ip_per_minute` (10); what they do is in [mint-api.md](mint-api.md), *Limits*.

A `trusted_proxies` entry wider than /8 (IPv4) or /16 (IPv6), such as `0.0.0.0/0`, would let any
client set its own address and escape the per-address limit, so it is refused, at startup and at
reload: `mintmark.yaml line N: trusted_proxies: <prefix> trusts nearly every address; list your
proxies' own addresses (at most /8 for IPv4, /16 for IPv6)`. List only the hop that connects to
the minter. There is no path-prefix key: a reverse proxy serving the minter under a prefix strips
it.

## Startup

Order, stopping at the first fatal:

1. Make the process non-dumpable, core limit 0. Failure: fatal.
2. `/etc/sops/audit.yaml` exists: fatal.
3. Config missing, unparsable, unknown or duplicate key, bad value: fatal, naming the key.
4. Data directory missing or not writable (a probe file is created and removed), or writable by
   group or other: fatal. `<data>/operator_signers` writable by group or other: fatal. Another
   minter holding `<data>/serve.lock`: fatal, `"another minter is using the data directory"`
   (one minter per data directory; the lock is held until exit).
5. Signing key: with `signing_key_file`, its mode has group or other bits, or its `.pub` is
   missing or not one `ssh-ed25519` or `ssh-mldsa44-ed25519` public key: fatal. Without, `<data>/signing_key` missing: generate
   one of `signing_key_type` with `ssh-keygen` (an `ssh-keygen` too old for the type, before OpenSSH 10.6: fatal,
   never another type instead) and log `signing_key_generated` with public key and fingerprint; present but group or
   other readable: fatal.
5a. With `tls`: `key_file`'s mode has group or other bits → fatal, naming the file and mode,
   before it is opened; the pair fails to load or does not match, or the certificate is not yet
   valid or has expired → fatal, naming the file and the cause. A key file that changes while it
   is loaded (a renewal landing) is looked at again up to three times. Success: log `tls_loaded`
   with `subject`, `sha256`, `not_after`. The key is loaded only by Go's TLS library, in one
   package, and never logged.
6. Listen; with `tls`, HTTPS only (Go's defaults: TLS 1.2 and later, its cipher suites;
   HTTP/1.1). Failure: fatal.
7. Load trust (not-ready causes, logged as `not_ready` with each reason; the process stays up):
   no operator key in `<data>/operator_signers`; policy or `.sops.yaml` missing, unparsable,
   unsigned, wrongly signed, failing `mintmark policy check`, or `.sops.yaml`'s hash not the policy's
   `sops_config_sha256`; policy `serial` lower than the record, or equal with other bytes.
   Ready: log `ready` with policy path, serial and hash, `.sops.yaml` hash, signer names.
8. Token store unreadable, unparsable, or writable by group or others: logged as `token_store_unreadable` with the reason, and
   every mint answers `503 not_ready` while it stays so; rechecked on each request, and logged
   `token_store_readable` once it is fixed. No restart is needed.

Exit codes: 0 on `SIGTERM`/`SIGINT` after in-flight requests finish (10 s grace); 1 on a fatal
startup problem; 2 on bad flags. `SIGHUP` reloads (below) and does not stop the minter.

## Reload

The minter checks its files every 30 seconds and at once on `SIGHUP`, by content (SHA-256), so
a file replaced by rename is seen too, except through a Docker single-file mount: there the
container keeps the old file until it restarts. Unchanged files are
neither parsed nor logged; a failure is logged once per distinct content.

1. **`mintmark.yaml`**: parsed as at startup. A change to a field that needs a restart (above) →
   `config_reload` with `outcome: needs_restart`, everything kept. Invalid → `outcome: refused`,
   everything kept. Valid → `outcome: applied`; the log level, limits and trusted proxies act at
   once. When the new configuration points `tls` at other files, that pair is loaded first (as
   in step 5a); if it does not load, the whole configuration is refused (`outcome: refused`,
   `reason` starting `tls:`), the old configuration and pair stay in force, and each check tries
   again until the files or the paths are fixed.
2. **TLS pair**, with `tls`: a changed pair is loaded as in step 5a → `tls_reloaded`; a broken
   pair, one not yet valid or expired, is refused, keeping the pair in use →
   `tls_reload_refused`. Handshakes after a reload use the new pair; open connections keep
   theirs. Within 14 days of expiry, `tls_certificate_expiring` is logged once a day.
3. **Trust** (the policy, `.sops.yaml`, their signatures, `operator_signers`): loaded with
   startup step 7's rules. Success → `config_reload` with the new serial, hashes and signers; a
   not-ready minter becomes ready. Failure → `policy_rejected`, and the last valid trust stays in
   force, unless a key that signed it is no longer trusted (removed from `operator_signers`, past
   its `valid-before`, or the file unreadable): then the minter drops it and is not ready until a
   policy signed by a trusted key loads.

A request uses the configuration and trust in force when it started, never a mix. Mount
directories, not single files, for anything that changes while the minter runs.

## `mintmark healthcheck`

```text
mintmark healthcheck [--config <file>] [--timeout <duration>]
```

Asks the minter on this machine for `GET /readyz`, for the image's `HEALTHCHECK` (no shell or
`curl` needed). It calls `listen`'s IP address when it names one, else loopback (`::1` for `::`,
`127.0.0.1` otherwise). `--config` as `serve`; `--timeout` 5s, at most 1m. With `tls` it speaks
HTTPS and trusts exactly the certificate in `cert_file`, whatever its names (it never reads the
key), and fails once that certificate has expired. When the minter serves another certificate
(it refused new files, or has not loaded them yet), it reports `unreachable` and says so; a
refused renewal keeps it failing until the files are fixed, which is the alert. Prints one line, `ready`,
`not ready: <failing checks> (…)` or `unreachable: <cause>`, and exits 0 when ready, 1 when not
ready or unreachable, 2 on bad flags. Warnings do not change the exit status.

## Data directory

| File | Mode | Written by | Contents |
|---|---|---|---|
| `operator_signers` | 0600 | `operator-key` (milestone 3) | operator public keys |
| `signing_key`, `signing_key.pub` | 0600, 0644 | `serve`, through `ssh-keygen` | the minter's signing key, if generated |
| `tokens.json`, `tokens.lock` | 0600 | `token create`, `rotate`, `revoke` | [token-commands.md](token-commands.md) |
| `token-usage.json` | 0600 | `serve` | last-used time per token id |
| `policy-state.json` | 0600 | `serve` | `{"serial":N,"policy_sha256":"…"}` |
| `serve.lock` | 0600 | `serve` | empty; an exclusive lock held while a minter runs |
| `audit.jsonl` | 0600 | `serve`, `token`, `operator-key` | the audit record, never rotated by Mintmark ([audit-log.md](audit-log.md)) |
| `attempts.jsonl`, `.1` to `.5` | 0600 | `serve` | refused attempts before a valid token, rotated at 10 MiB |
| `audit.lock` | 0600 | all of the above | empty; an exclusive lock held while appending or rotating |

Every write except the two record files' appends is a temporary file in the same directory,
`fsync`, rename.

## Logs

JSON lines on stdout: `ts`, `level`, `event`, then event fields. Which of them are also written
to `audit.jsonl` or `attempts.jsonl`, and the shapes milestone 5 added (`attempt`,
`attempts_summary`, `config_reload`, `policy_rejected`, `tls_loaded`, `tls_reloaded`,
`tls_reload_refused`, `tls_certificate_expiring`, `audit_file_large`, `audit_write_failed`,
`mint_rate_limited_summary` and the admin echoes), are in [audit-log.md](audit-log.md). Events:
`signing_key_generated`, `not_ready`, `ready`, `policy_serial_first`, `token_store_unreadable`,
`token_store_readable`, `token_usage_unwritable`, `reload_failed` (level `error`, a fixed
`reason`: a reload check failed unexpectedly, and the configuration and trust in force are kept;
the next check runs as usual), `http_error` (Go's HTTP server reported a
problem on a connection; its text, which may hold what the client sent, is not logged; at most
one line per 10 seconds, the next carrying a `suppressed` count), `mint` (fields:
`request_id`, `outcome`, `token_id`, `token_name`, `host`, `service`, `secrets` with `name`,
`rotation`, `content_sha256`, `dry_run`, `duration_ms`, `scheme` when a trusted proxy sent
`X-Forwarded-Proto`, and `error` for a refusal), `shutdown`. A `401` is an `attempt`, not a
`mint` line; its `reason` (such as `unknown token id` or `token revoked`) is for the log reader
only and never in the response.
No request body, header value or generated value at any level.

## `mintmark signing-key show`

```text
mintmark signing-key show [--config <file>] [--data-dir <dir>]
```

Prints `name`, `public_key`, `fingerprint`, `allowed_signers` lines from the public key only.
With no key yet: exit 1, `"no signing key yet: start mintmark serve once"`; generates nothing.
