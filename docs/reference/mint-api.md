# The minter's HTTP API

What `mintmark serve` answers, exactly.
The health endpoints, `/healthz` and `/readyz`, are in [health-and-status.md](health-and-status.md);
the log and audit lines each request produces in [audit-log.md](audit-log.md).

## Routes

| Method and path | Auth | Request slot | Notes |
|---|---|---|---|
| `POST /v1/mint` | Bearer token | yes | below |
| `GET /v1/hosts` | Bearer token | yes | the hosts this token may mint for |
| `GET /v1/types` | Bearer token | yes | the value types and their lengths |
| `GET /v1/signing-key` | none | yes | |
| `GET /v1/openapi.json` | none | yes | this API, as OpenAPI 3.1 |
| `GET /healthz` | none | no | liveness, [health-and-status.md](health-and-status.md) |
| `GET /readyz` | none | no | readiness, [health-and-status.md](health-and-status.md) |
| anything else | | | `404`, empty body; a routed path with another method: `405`, empty body, `Allow` set |

A deployment facing the internet forwards only `/v1/*`: `/healthz` and `/readyz` show the loaded
policy's hashes and signers and the audit file's size, and are for the minter's own network.

Every response: `Cache-Control: no-store`; no `Server` header; JSON bodies are
`application/json; charset=utf-8` and end with one `\n`. One exception: a request that is not
valid HTTP (a malformed header line, headers over 8 KiB, an unknown `Transfer-Encoding`, an
unsupported HTTP version) is answered by Go's HTTP server before Mintmark sees it, with fixed
plain text (`400`, `431`, `501` or `505`) and without these headers. That answer never holds
anything from the request, and is not logged; the connection cap and timeouts below bound it.

## Limits

| Limit | Value | Over it |
|---|---|---|
| Header read | 5 s | connection closed |
| Request read (headers and body) | 15 s | connection closed |
| Mint deadline | 25 s from the end of the body read | `500 internal` |
| Response write | 50 s from the end of the headers, so a completed mint's response is never cut off | connection closed |
| Idle keep-alive | 60 s | connection closed |
| Header size | 8 KiB | Go's `431` |
| Requests in progress | 32 | `429 rate_limited`, `Retry-After: 1`, at once |
| Open connections | 256, shared by every client | new connections wait to be accepted |
| Per token | `limits.per_token_per_minute` (30) | `429 rate_limited` |
| All valid tokens together | `limits.global_per_minute` (120) | `429 rate_limited` |
| Failed authentications per address | `limits.auth_failures_per_ip_per_minute` (10) | `429 rate_limited` before the token is looked at |

The rate limits are token buckets refilled at N a minute with a burst of N
([mintmark-config.md](mintmark-config.md) sets them). `Retry-After` is the wait in whole seconds,
at least 1. The global limit is checked before the per-token one and both reserve together, so a
token over its own limit does not use up the global budget. An address is blocked only by its own
failed authentications; IPv6 addresses count by /64. Failures that pass the gate together put the
address's bucket into debt, capped at 32, so a blocked address is let in again within about 3.4
minutes at the default limit. At most 10,000 addresses are tracked; a new one past that is not
limited per address until room frees. Limits live in memory: a restart resets them.

The client address is the peer's, unless the peer is in `trusted_proxies`: then it is the
rightmost address in `X-Forwarded-For` that is not itself a trusted proxy. A malformed
`X-Forwarded-For` or `X-Forwarded-Proto` from a trusted proxy is `400 invalid_request`.

## Request order

Every request, each step answering with the first failure:

1. Route: an unknown path `404`, another method `405`. `/healthz` and `/readyz` are answered here.
2. Request slot: the cap of 32 full → `429`, `Retry-After: 1`, recorded as an `attempt` on a
   token route. `/v1/signing-key` and `/v1/openapi.json` are answered here.
3. Client address (above): malformed forwarded headers → `400 invalid_request`, an `attempt`.
4. Address gate, when an `Authorization` header is present: the address has used up its failed
   authentications → `429`, an `attempt`.
5. Authenticate (step 1 of `POST /v1/mint` below) → `401`, an `attempt`, drawing on the
   address's failure bucket.
6. Global, then per-token limit → `429`. On `/v1/mint` a `mint` event with `error:
   rate_limited`, past the first `per_token_per_minute` in a minute counted into one
   `mint_rate_limited_summary`; not audited on `/v1/hosts` and `/v1/types`.
7. Not ready → `503 not_ready`.
8. The route's own steps: `POST /v1/mint` steps 3 to 8 below.

Every `429` has the detail `"too many requests; retry later"`.

## `POST /v1/mint`

### Request body

```json
{
  "host": "app-host-02",
  "service": "myapp",
  "secrets": [
    { "name": "MYAPP_JWT_SECRET", "type": "base64", "bytes": 32, "rotation": "allowed",
      "comment": "Signs login sessions. Changing it logs everyone out." },
    { "name": "MYAPP_DB_PASSWORD", "type": "alphanumeric", "length": 32, "rotation": "allowed" },
    { "name": "MYAPP_DATA_KEY", "type": "base64", "bytes": 32, "rotation": "forbidden",
      "comment": "Encrypts stored files. Changing it makes them unreadable." }
  ],
  "dry_run": false
}
```

Every rule must hold; any failure refuses the whole request:

| Field | Rule |
|---|---|
| Body | `Content-Type: application/json`; at most 16 KiB; valid UTF-8; strict JSON parsing; unknown fields and duplicate keys refused |
| `host` | exactly a host in the signed policy, and permitted for the token; host names match `^[a-z0-9][a-z0-9.-]{0,62}$` |
| `service` | `^[a-z0-9][a-z0-9-]{0,62}$` |
| `secrets` | 1 to 32 entries |
| `name` | `^[A-Z][A-Z0-9_]{0,63}$`; unique within the request; not starting `SOPS_`; not ending with an unencrypted suffix (default `_unencrypted`); starting with the service prefix when the policy requires it (below) |
| `type` | one of the value types below |
| `bytes` / `length` | present for the types that take it, absent otherwise, within its bounds |
| `comment` | optional; 1 to 200 characters; printable only (Unicode graphic characters and the ASCII space, no control or format characters such as bidirectional overrides), no leading or trailing space; written into the receipt, never into the encrypted file |
| `rotation` | required on every secret: `allowed` or `forbidden` |
| `dry_run` | optional boolean |

The validated `host`, `service` and each `name` are the only request values that reach a file
path. The minter never writes to the requester's repository or filesystem: the path is returned
as data.

### Value types

Every value comes from the operating system's cryptographically secure random generator.

| Type | Parameter | Bounds | Output |
|---|---|---|---|
| `base64` | `bytes` | 16 to 128 | standard base64 with padding |
| `base64url` | `bytes` | 16 to 128 | URL-safe base64, no padding |
| `hex` | `bytes` | 16 to 128 | lowercase hex |
| `alphanumeric` | `length` | 16 to 128 | `A-Z a-z 0-9`, uniform (no modulo bias) |
| `uuid` | none | none | UUID version 4 |

No type produces a character that needs quoting in a dotenv file (`$`, quotes, spaces, `#`), so
no value can be changed by Docker Compose's variable interpolation.

### Processing

Processing order, each step answering with the first failure (steps 1 and 2 sit inside the
request order above, at its steps 5 and 7):

1. `Authorization: Bearer <token>`: exactly one header, exactly that scheme and one space; token
   grammar `^mmk_tok_[A-Za-z0-9]{22}_[A-Za-z0-9_-]{43}$`. Missing, malformed, unknown, expired or
   revoked → `401 unauthorized`, detail `"missing or invalid token"`, and
   `WWW-Authenticate: Bearer`.
   One exception: while the token store cannot be read ([mintmark-config.md](mintmark-config.md), startup
   step 8), no token can be checked, so every request with a token in the grammar gets step 2's
   `503 not_ready`: telling real callers the truth outweighs hiding from a stranger that the
   minter is broken.
2. Not ready (startup checks, [mintmark-config.md](mintmark-config.md)) → `503 not_ready`, detail `"the minter is not ready; see its log"`.
3. `Content-Type` is exactly `application/json`, optionally `; charset=utf-8` (case-insensitive
   parameter name and value) → else `415 unsupported_media_type`.
4. Body over 16,384 bytes → `413 too_large`.
5. Body not valid UTF-8, not one JSON object, duplicate key at any depth, unknown field, wrong
   type, or trailing data → `400 invalid_request`, detail naming the JSON path (`secrets[2].name`)
   and the rule (`"unknown field"`, `"duplicate key"`, `"must be a string"`).
6. The field rules above, in field order (`host`, `service`, then each secret in order: `name`,
   `type`, `bytes`/`length`, `rotation`, `comment`) → `400 invalid_request` naming the path and
   the rule (`"must match ^[A-Z][A-Z0-9_]{0,63}$"`, `"must start with MYAPP_"`, `"duplicate
   name"`). Never the submitted value.
7. `host` not in the policy, or not in the token's hosts → `403 host_not_permitted`, detail
   `"host not permitted for this token"` (one response for both, so a token cannot probe which hosts exist). The same `403` when a
   file's path would get other recipients than the host's (`.sops.yaml` gives the path a set
   other than the host's sample path's, or none): the recipients the policy check approved for
   the host are the only ones a file of it is encrypted to, whatever the service and names. The
   cause goes to the log only.
8. Mint each secret (generate, render, encrypt, check, sign; the receipt signature is checked
   against the public key loaded at startup). Any failure → `500 internal`,
   detail `"internal error"`, cause in the log with the request id; no file in the response.

`request_id` is a random UUID v4 made at step 1 and present in every response body after
routing, errors included, and in the log line.

Service prefix: with `require_service_prefix`, a name must start with the service in upper
case with `-` turned into `_`, followed by `_` (`myapp` → `MYAPP_`, `my-app` → `MY_APP_`).

### `201 Created`

```json
{
  "request_id": "0b7d6c1e-...-3f2a",
  "signing_key_fingerprint": "SHA256:...",
  "files": [
    {
      "name": "MYAPP_JWT_SECRET",
      "rotation": "allowed",
      "path": "hosts/app-host-02/secrets/myapp/MYAPP_JWT_SECRET.env.sops",
      "file": "<the SOPS-encrypted dotenv file, as text>",
      "receipt_path": "hosts/app-host-02/secrets/myapp/MYAPP_JWT_SECRET.env.sops.mint",
      "receipt": "<the receipt, as text>"
    }
  ]
}
```

`files` has one entry per requested secret, in request order. The requester writes each `file`
to its `path` and each `receipt` to its `receipt_path`, byte for byte; `mintmark mint` does this.
`signing_key_fingerprint` is `SHA256:` and the unpadded base64 of the public key's
SHA-256, as `ssh-keygen -l` prints it. `receipt_path` is `path` + `.mint`. `file` and `receipt`
are the exact bytes to write, LF line endings, each ending with `\n`.

### Dry run

`"dry_run": true` passes steps 1 to 7 and answers `200 OK`:

```json
{"request_id":"…","dry_run":true,"files":[{"name":"…","rotation":"allowed","path":"…","receipt_path":"…"}]}
```

Nothing is generated, encrypted or signed. Step 7 has run in full, recipients of every path
included, so a dry run that answers `200` predicts the real outcome short of a `500`.

## `GET /v1/signing-key`

No auth; answers even when not ready, once the key is loaded (else `503 not_ready`).

```json
{"name":"mint-01","public_key":"ssh-ed25519 AAAA…","fingerprint":"SHA256:…",
 "allowed_signers":"mint-01 namespaces=\"mintmark/v1\" ssh-ed25519 AAAA…"}
```

The same four values, as `key: value` lines, are what `mintmark signing-key show` prints.

## `GET /v1/hosts`

The hosts the token may mint for **and** the loaded policy names, sorted by name, so a token never
learns another host. A host a reload drops disappears at once.

```json
{
  "hosts": [
    {"name": "app-host-01",
     "path_template": "hosts/app-host-01/secrets/{service}/{name}.env.sops"}
  ],
  "policy": {"serial": 7, "sha256": "…64 hex…", "signer": "alice"},
  "sops_config": {"sha256": "…64 hex…", "signer": "alice"}
}
```

`path_template` is the policy's template with `{host}` filled in. `policy` and `sops_config` are
the loaded files' SHA-256 and the names of the operator keys that signed them;
`sops_config` is `null` when no host takes its recipients from it. Every token holder sees the
signer names, so name operator keys by role, not by email address.

## `GET /v1/types`

```json
{"types": [
  {"type": "base64", "parameter": "bytes", "min": 16, "max": 128,
   "output": "standard base64 with padding"},
  {"type": "uuid", "parameter": null, "min": null, "max": null, "output": "UUID version 4"}
]}
```

One entry per value type, in this order (`base64`, `base64url`, `hex`, `alphanumeric`, `uuid`).
It is the same table `POST /v1/mint` validates against, so the two cannot disagree. `parameter`
is `bytes`, `length` or `null`.

## `GET /v1/openapi.json`

An OpenAPI 3.1 description of every route above, `application/json; charset=utf-8`, built into
the binary: the same file on every install, with relative paths only (no `servers` URL), so it
holds nothing about a deployment. Its source is
[internal/serve/openapi.json](../../internal/serve/openapi.json); a test fails if it differs from
the router, the error codes below, or the request rules.

## Errors

Errors are JSON, `{"error": "<code>", "detail": "<safe message>", "request_id": "..."}`. A detail
may name the field that failed and the rule it broke. It never echoes a submitted value back,
and never includes internal paths, stack traces or configuration.

| Status | Code | When |
|---|---|---|
| 400 | `invalid_request` | Schema or validation failure |
| 401 | `unauthorized` | Missing, malformed, unknown, expired or revoked token (one response for all) |
| 403 | `host_not_permitted` | Host unknown, or not permitted for this token (one response for both) |
| 413 | `too_large` | Body over the limit |
| 415 | `unsupported_media_type` | Not JSON |
| 429 | `rate_limited` | Over a rate limit; `Retry-After` set |
| 500 | `internal` | Anything else; the detail is generic, the log has the cause |
| 503 | `not_ready` | No valid signed policy, or configuration or signing key unavailable |
