# `mintmark serve` and `mintmark.yaml`

The minter's command, configuration file, startup checks, data directory and log (product spec
sections 4.6, 6.1 to 6.3, N8, N18). Its HTTP API is in [mint-api.md](mint-api.md); the token
commands and store in [token-commands.md](token-commands.md).

## Command

```text
mintmark serve [--config <file>] [--policy <file>] [--sops-config <file>] [--data-dir <dir>]
```

- `--config`: default `$MINTMARK_CONFIG`, else `/config/mintmark.yaml`.
- `--policy`: default `/config/policy.yaml`; its signature is `<policy>.sig`. (`MINTMARK_POLICY`
  is a workstation variable, F38, and `serve` does not read it.)
- `--data-dir`: default `/data`.
- `--sops-config`: default the policy's `sops_config_file`; its signature is `<file>.sig`. The
  override is safe because `.sops.yaml` is bound to the policy by its hash (F86): a different
  file fails to load. It lets the same signed policy serve both the container (`/repo/.sops.yaml`)
  and a local process.

## File grammar

UTF-8, LF only, at most 64 KiB, one YAML document, with the policy's refusals (anchors, aliases,
merge keys, tags, duplicate keys). Exactly these keys:

| Key | Required | Type | Default | Rule | Acts in |
|---|---|---|---|---|---|
| `name` | yes | string | | `^[a-z0-9][a-z0-9.-]{0,62}$` (F84) | 4 |
| `repository` | yes | string | | the repository whose signed policy this minter serves, as in the policy's `repository` ([policy-format.md](policy-format.md)); a policy naming another is refused as not validly signed (F86) | 4 |
| `listen` | no | string | `":8080"` | `host:port`, port 1 to 65535; host empty, an IP literal or `localhost` | 4 |
| `signing_key_file` | no | string | (generated in data dir) | absolute path; `<path>.pub` must exist | 4 |
| `trusted_proxies` | no | list of CIDR | `[]` | 0 to 64, valid CIDRs, no duplicates | 5 |
| `tls` | no | mapping | | `cert_file`, `key_file`, both absolute paths | 5 (refused in 4) |
| `limits` | no | mapping | see below | positive integers ≤ 1,000,000 | 5 |
| `log` | no | mapping | `{level: info}` | `level`: `debug`, `info`, `warn`, `error` | 4 |

`limits` keys: `per_token_per_minute` (30), `global_per_minute` (120),
`auth_failures_per_ip_per_minute` (10). Parsed and validated now, enforced from milestone 5.

## Startup (6.3)

Order, stopping at the first fatal:

1. Make the process non-dumpable, core limit 0 (N8). Failure: fatal.
2. `/etc/sops/audit.yaml` exists: fatal.
3. Config missing, unparsable, unknown or duplicate key, bad value: fatal, naming the key.
   `tls` present: fatal, `"native TLS arrives in milestone 5; use a reverse proxy"`.
4. Data directory missing or not writable (a probe file is created and removed), or writable by
   group or other: fatal. `<data>/operator_signers` writable by group or other: fatal. Another
   minter holding `<data>/serve.lock`: fatal, `"another minter is using the data directory"`
   (one minter per data directory; the lock is held until exit).
5. Signing key: with `signing_key_file`, its mode has group or other bits, or its `.pub` is
   missing or not one ed25519 public key: fatal. Without, `<data>/signing_key` missing: generate
   with `ssh-keygen` and log `signing_key_generated` with public key and fingerprint; present but group or
   other readable: fatal.
6. Listen. Failure: fatal.
7. Load trust (not-ready causes, logged as `not_ready` with each reason; the process stays up):
   no operator key in `<data>/operator_signers`; policy or `.sops.yaml` missing, unparsable,
   unsigned, wrongly signed, failing F62, or `.sops.yaml`'s hash not the policy's
   `sops_config_sha256`; policy `serial` lower than the record, or equal with other bytes (F86).
   Ready: log `ready` with policy path, serial and hash, `.sops.yaml` hash, signer names.
8. Token store unreadable, unparsable, or writable by group or others: logged as `token_store_unreadable` with the reason, and
   every mint answers `503 not_ready` while it stays so; rechecked on each request, and logged
   `token_store_readable` once it is fixed. No restart is needed.

Exit codes: 0 on `SIGTERM`/`SIGINT` after in-flight requests finish (10 s grace); 1 on a fatal
startup problem; 2 on bad flags.

## Data directory

| File | Mode | Written by | Contents |
|---|---|---|---|
| `operator_signers` | 0600 | `operator-key` (milestone 3) | operator public keys |
| `signing_key`, `signing_key.pub` | 0600, 0644 | `serve`, through `ssh-keygen` | the minter's signing key, if generated |
| `tokens.json`, `tokens.lock` | 0600 | `token create`, `rotate`, `revoke` | [token-commands.md](token-commands.md) |
| `token-usage.json` | 0600 | `serve` | last-used time per token id |
| `policy-state.json` | 0600 | `serve` | `{"serial":N,"policy_sha256":"…"}` (F86) |
| `serve.lock` | 0600 | `serve` | empty; an exclusive lock held while a minter runs |

Every write is a temporary file in the same directory, `fsync`, rename.

## Logs

JSON lines on stdout: `ts`, `level`, `event`, then event fields. Events:
`signing_key_generated`, `not_ready`, `ready`, `policy_serial_first`, `token_store_unreadable`,
`token_store_readable`, `token_usage_unwritable`, `http_error` (Go's HTTP server reported a
problem on a connection; its text, which may hold what the client sent, is not logged), `mint` (fields of N18:
`request_id`, `outcome`, `token_id`, `token_name`, `host`, `service`, `secrets` with `name`,
`rotation`, `content_sha256`, `dry_run`, `duration_ms`, and `error` for a refusal, with
`reason` for the log reader only: a `401`'s cause, such as `unknown token id` or `token revoked`,
which the response never says), `shutdown`.
No request body, header value or generated value at any level (N2).

## `mintmark signing-key show`

```text
mintmark signing-key show [--config <file>] [--data-dir <dir>]
```

Prints `name`, `public_key`, `fingerprint`, `allowed_signers` lines from the public key only.
With no key yet: exit 1, `"no signing key yet: start mintmark serve once"`; generates nothing.
