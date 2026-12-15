# Data model: hardening and operations for `mintmark serve`

What milestone 5 adds to milestone 4's model (`specs/003-serve-mint-tokens/data-model.md`, which
stands). Formats are in [contracts/](contracts/).

## Operational configuration (`mintmark.yaml`), now partly reloadable

| Field | Reloadable | Acts from |
|---|---|---|
| `name`, `repository`, `listen`, `signing_key_file` | no: a change is refused, needs a restart | 4 |
| `tls` present or absent | no | 5 |
| `tls.cert_file`, `tls.key_file` | yes | 5 |
| `trusted_proxies` | yes; each prefix at least /8 (IPv4) or /16 (IPv6) | 5 |
| `limits.*` | yes | 5 |
| `log.level` | yes | 4 |

A reload applies a whole valid file or nothing (R4).

## TLS pair (in memory)

`{certificate chain, private key (inside crypto/tls only), subject, sha256 (leaf DER), not_after,
file stats}`. Held behind an atomic pointer; replaced only by a pair that loaded, matched and has
not expired. The key never leaves `internal/tlskey` except inside the `tls.Certificate` value Go's
TLS stack uses.

## Loaded trust (milestone 4), now swappable

Milestone 4's `policy.Loaded` plus a reference count. States: **none** (not ready) → **current**
→ **retired** (replaced, still held by requests) → **closed** (last holder done; private
`.sops.yaml` copy deleted). A rejected candidate never becomes current.

## Rate limit state (in memory, lost on restart)

- Per token id: bucket of `per_token_per_minute`.
- Global: bucket of `global_per_minute`.
- Per client key (IPv4 address, or IPv6 /64): bucket of `auth_failures_per_ip_per_minute`; at most
  10,000 keys; a further key has none until room frees, and is not limited per address.
- Rate-limit refusals per token per minute: the first `per_token_per_minute` are `mint` events,
  the rest counted into one `mint_rate_limited_summary` (a summariser keyed by token id).

## Client address

`peer` (from the connection) → `client` (peer, or from `X-Forwarded-For` when the peer is a
trusted proxy) → `client key` (client, IPv6 reduced to its /64) for limits and summaries. The
audit event's `client` is the full client address.

## Audit event (`audit.jsonl`) and refused attempt (`attempts.jsonl`)

See [contracts/audit-log.md](contracts/audit-log.md). Both are append-only JSON lines, mode 0600,
written under `<data>/audit.lock`. `audit.jsonl` is never rotated; `attempts.jsonl` rotates at
10 MiB to `.1` … `.5`.

## Attempt counter (in memory)

Per client key per wall-clock minute: count written singly so far, count summarised, counts per
error code. Flushed as one `attempts_summary` when the minute ends. At most 1,000 keys, then one
`other` counter (phase 4 re-review: bounds a many-address flood to about 1,600 lines a minute).

## Admin snapshot (in memory)

The reload loop's last view of the token store (`id`, `name`, `hosts`, `revoked`) and of
`operator_signers` (`name`, `fingerprint`), diffed each pass to echo admin changes to stdout (R6).

## Readiness report

See [contracts/health-and-status.md](contracts/health-and-status.md). Built from the state above
on each request; holds nothing secret.

## Data directory, additions

| File | Mode | Written by | Contents |
|---|---|---|---|
| `audit.jsonl` | 0600 | `serve`, token and operator-key commands | audit events, never rotated |
| `attempts.jsonl`, `.1` to `.5` | 0600 | `serve` | refused attempts and summaries, rotated at 10 MiB |
| `audit.lock` | 0600 | all of the above | empty; `flock` for appends and rotation |
