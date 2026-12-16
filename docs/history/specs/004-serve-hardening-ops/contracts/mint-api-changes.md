# Contract: the minter's HTTP API in milestone 5

Changes to `docs/reference/mint-api.md`. Everything there stands unless changed here.

## Routes

| Method and path | Auth | Request slot | Notes |
|---|---|---|---|
| `POST /v1/mint` | token | yes | |
| `GET /v1/hosts` | token | yes | F35 |
| `GET /v1/types` | token | yes | F36 |
| `GET /v1/signing-key` | none | yes | |
| `GET /v1/openapi.json` | none | yes | F37 |
| `GET /healthz` | none | no | N13 |
| `GET /readyz` | none | no | N14, [health-and-status.md](health-and-status.md) |

Every response, as before: `Cache-Control: no-store`, no `Server` header (N9). The sentence about
Go's own fixed-text answers gains: they are bounded by the connection cap and timeouts.

## Processing order

Research R11. New answers:

| Status | Code | When | Recorded as |
|---|---|---|---|
| 429 | `rate_limited` | request cap full (`Retry-After: 1`), or the address's failure bucket empty | attempt |
| 400 | `invalid_request` | malformed `X-Forwarded-For` or `X-Forwarded-Proto` from a trusted proxy | attempt |
| 429 | `rate_limited` | global or per-token limit | `mint` audit event (on `/v1/mint`); not audited on discovery routes |

Details are fixed strings: `"too many requests; retry later"` for every `429`.

## `GET /v1/hosts`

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

Hosts the token may use **and** the loaded policy names, sorted by name. `path_template` is the
policy's template with `{host}` filled in. `sops_config` is `null` when no host uses it.

## `GET /v1/types`

```json
{"types": [
  {"type": "base64", "parameter": "bytes", "min": 16, "max": 128,
   "output": "standard base64 with padding"},
  {"type": "uuid", "parameter": null, "min": null, "max": null, "output": "UUID version 4"}
]}
```

One entry per type of F3, in F3's order (`base64`, `base64url`, `hex`, `alphanumeric`, `uuid`),
from `internal/mint`'s table, the same table validation uses; `parameter` is `bytes`, `length` or
`null`.

## `GET /v1/openapi.json`

OpenAPI 3.1, `application/json`. Relative paths only, no `servers` URL. Checked by a test against
the router, the error table and the request rules (research R9).
