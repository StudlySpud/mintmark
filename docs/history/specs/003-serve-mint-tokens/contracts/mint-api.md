# Contract: the minter's HTTP API in milestone 4

Sections 5.1 to 5.4 of the product spec are the contract; this file fixes what they leave open
and what this milestone routes. Milestone 5 adds the other endpoints of 5.1.

## Routes

| Method and path | Auth | This milestone |
|---|---|---|
| `POST /v1/mint` | Bearer token | yes |
| `GET /v1/signing-key` | none | yes |
| anything else | | `404`, empty body; a routed path with another method: `405`, empty body, `Allow` set |

Every response: `Cache-Control: no-store`; no `Server` header; JSON bodies are
`application/json; charset=utf-8` and end with one `\n`. One exception: a request that is not
valid HTTP (a malformed header line, headers over 8 KiB, an unknown `Transfer-Encoding`, an
unsupported HTTP version) is answered by Go's HTTP server before Mintmark sees it, with fixed
plain text (`400`, `431`, `501` or `505`) and without these headers. That answer never holds
anything from the request, and is not logged; milestone 5's connection limits cover it.

## `POST /v1/mint`

Processing order, each step answering with the first failure:

1. `Authorization: Bearer <token>`: exactly one header, exactly that scheme and one space; token
   grammar `^mmk_tok_[A-Za-z0-9]{22}_[A-Za-z0-9_-]{43}$`. Missing, malformed, unknown, expired or
   revoked → `401 unauthorized`, detail `"missing or invalid token"`, and
   `WWW-Authenticate: Bearer`.
   One exception: while the token store cannot be read (contract `mintmark-config.md`, startup
   step 8), no token can be checked, so every request with a token in the grammar gets step 2's
   `503 not_ready` (the operator, 2026-12-14: telling real callers the truth outweighs hiding from a
   stranger that the minter is broken).
2. Not ready (6.3) → `503 not_ready`, detail `"the minter is not ready; see its log"`.
3. `Content-Type` is exactly `application/json`, optionally `; charset=utf-8` (case-insensitive
   parameter name and value) → else `415 unsupported_media_type`.
4. Body over 16,384 bytes → `413 too_large`.
5. Body not valid UTF-8, not one JSON object, duplicate key at any depth, unknown field, wrong
   type, or trailing data → `400 invalid_request`, detail naming the JSON path (`secrets[2].name`)
   and the rule (`"unknown field"`, `"duplicate key"`, `"must be a string"`).
6. Field rules of 5.2, in field order (`host`, `service`, then each secret in order: `name`,
   `type`, `bytes`/`length`, `rotation`, `comment`) → `400 invalid_request` naming the path and
   the rule (`"must match ^[A-Z][A-Z0-9_]{0,63}$"`, `"must start with MYAPP_"`, `"duplicate
   name"`). Never the submitted value.
7. `host` not in the policy, or not in the token's hosts → `403 host_not_permitted`, detail
   `"host not permitted for this token"` (one response for both, F27). The same `403` when a
   file's path would get other recipients than the host's (`.sops.yaml` gives the path a set
   other than the host's sample path's, or none): the recipients the policy check approved for
   the host are the only ones a file of it is encrypted to, whatever the service and names. The
   cause goes to the log only.
8. Mint each secret (generate, render, encrypt, check, sign; the receipt signature is checked
   against the public key loaded at startup). Any failure → `500 internal`,
   detail `"internal error"`, cause in the log with the request id; no file in the response.

`request_id` is a random UUID v4 made at step 1 and present in every response body after
routing, errors included, and in the log line.

Service prefix (F64): with `require_service_prefix`, a name must start with the service in upper
case with `-` turned into `_`, followed by `_` (`myapp` → `MYAPP_`, `my-app` → `MY_APP_`).

### `201 Created`

As 5.3. `signing_key_fingerprint` is `SHA256:` and the unpadded base64 of the public key's
SHA-256, as `ssh-keygen -l` prints it. `receipt_path` is `path` + `.mint`. `file` and `receipt`
are the exact bytes to write, LF line endings, each ending with `\n`.

### Dry run (F9)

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
