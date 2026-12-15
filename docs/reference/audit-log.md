# Logs, the audit file and the attempts file

What the minter records (product spec section 7.3, N17 to N20): its log on stdout, the audit
record `audit.jsonl` and the refused attempts `attempts.jsonl`, both in its data directory. The
milestone 4 events are listed in [mintmark-config.md](mintmark-config.md), *Logs*.

Every line on stdout and in either file is one JSON object: `ts` (RFC 3339, UTC, seconds),
`level`, `event`, then the event's fields in the order listed (N17). No value, token, token hash,
request body, header value or private key, at any level (N2).

## Where each event goes

| Event | stdout | `audit.jsonl` | `attempts.jsonl` |
|---|---|---|---|
| `mint` (request with a valid token, every outcome) | yes | yes | |
| `mint_rate_limited_summary` (a token's rate-limit refusals past the first in a minute) | yes | yes | |
| `token_created`, `token_rotated`, `token_revoked`, `tokens_revoked_all` | minter's echo, `source: seen_by_minter` | the command's own | |
| `operator_key_added`, `operator_key_removed` | minter's echo | the command's own | |
| `config_reload`, `policy_rejected`, `tls_reloaded`, `tls_reload_refused` | yes | yes | |
| `audit_file_large` (once a day while over 100 MB) | yes | yes | |
| `attempt`, `attempts_summary` | yes | | yes |
| everything else (`ready`, `not_ready`, `http_error`, `reload_failed`, `tls_loaded`, `tls_certificate_expiring`, ...) | yes | | |

## Shapes

`mint`: N18's fields, plus `scheme` when a trusted proxy sent `X-Forwarded-Proto`.

`mint_rate_limited_summary` (level `warn`), once per token per minute when more than
`per_token_per_minute` of its requests got `429` from the per-token or global limit; the first
that many are `mint` events with `outcome: refused`, `error: rate_limited`, the rest are counted
here, so a token retrying in a loop grows `audit.jsonl` only as fast as the limits allow:

```json
{"ts":"…","level":"warn","event":"mint_rate_limited_summary","token_id":"tok_…",
 "token_name":"agent-cloud","minute":"2026-12-15T10:04:00Z","count":5821}
```

`attempt`:

```json
{"ts":"…","level":"warn","event":"attempt","request_id":"…","client":"203.0.113.9",
 "path":"/v1/mint","error":"unauthorized","reason":"unknown token id"}
```

`attempts_summary` (after the first `auth_failures_per_ip_per_minute` in a minute):

```json
{"ts":"…","level":"warn","event":"attempts_summary","client":"2001:db8:1:2::/64",
 "minute":"2026-12-14T19:31:00Z","count":4512,"errors":{"unauthorized":4400,"rate_limited":112}}
```

`client` is the address, or the /64 for IPv6, or `other` when more than 1,000 addresses were
seen in the minute. `path` is one of the routed paths, or `other`. An `attempt` names
`token_id` (after `error`) when the token's id exists in the store but the token was refused
(wrong secret, revoked, expired). `error` is `unauthorized`; `not_ready` while the token store
cannot be read; `rate_limited` when the request cap is full or the address has used up its
failed authentications; `invalid_request` for a trusted proxy's malformed `X-Forwarded-For` or
`X-Forwarded-Proto`.

Admin events carry: `token_id`, `token_name`, `hosts`, `expires` (create, rotate with
`replaced_token_id`); `token_id`, `token_name` (revoke); `count` (revoke all); `key_name`,
`fingerprint` (operator keys); and `source`: `command` in the file, `seen_by_minter` on stdout.
`tokens_revoked_all` also lists `token_ids`. The minter's echo calls a new token with the name of
one revoked in the same check a rotation, and several revoked at once leaving none active a
revoke-all. The echo sees only the result, so a `revoke --all` that revoked a single token is
echoed as `token_revoked`, and two single revokes inside one check as `tokens_revoked_all`; the
command's own event in `audit.jsonl` is the record.

Audit events (the `audit.jsonl` column) and the minter's echoes go to stdout at any `log.level`.
Single `attempt` lines are capped at 600 a minute across all addresses; past that, attempts are
counted into each address's `attempts_summary`. With at most 1,000 addresses a minute before
`other`, a flood from many addresses writes at most about 1,600 lines a minute.

`audit_file_large`: `file`, `size_bytes`, `action`. `audit_write_failed` (stdout only, level
`error`): `file`, `error` (`no space left`, `permission denied` or `write failed`), `action`.

`config_reload`: `outcome` (`applied`, `refused`, `needs_restart`), `files` changed, and for
trust: `serial`, `policy_sha256`, `sops_config_sha256`, signers; for refusals `reason`.
`policy_rejected`: `reasons` (milestone 4's not-ready reasons), `files` changed, the hashes of the
rejected files (`policy_sha256`, `sops_config_sha256`), and `kept`: when a trust stays in force, also
`kept_serial`, `kept_policy_sha256` and `kept_sops_config_sha256` naming it.

## Files

- Both mode 0600 in the data directory; appends and rotation under an exclusive `flock` on
  `audit.lock`.
- `audit.jsonl` is never rotated or trimmed by Mintmark. The operator may move it aside; the next
  append creates a new one.
- `attempts.jsonl` rotates before an append that finds it at 10,485,760 bytes or more: `.4`→`.5`,
  … `.1`→`.2`, file→`.1`; the old `.5` is deleted.
- A failed write is logged once as `audit_write_failed` (stdout, with the file name and the error
  kind) until a write succeeds; minting continues. While the minter's last write to `audit.jsonl`
  failed, `/readyz` carries the warning `audit_write_failing` (health-and-status.md). A failing
  `attempts.jsonl` is logged the same way but raises no warning.
