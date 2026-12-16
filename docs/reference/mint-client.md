# The mint client, `mintmark mint`

What an agent runs to mint secrets into a Git checkout without seeing them: flags, environment,
what it checks before writing, exit codes, and text and JSON output. The minter's side of the same
exchange is in [mint-api.md](mint-api.md).

## Synopsis

```text
mintmark mint [--server <url>] [--token-file <file>] [--repo <dir>] [--allowed-signers <file>]
              [--ca-file <file>] [--allow-http] [--replace] [--dry-run] [--json]
              --host <host> --service <service>
              --secret NAME:TYPE[:SIZE] ... [--comment NAME=text ...]
              --rotation allowed|forbidden | --rotation NAME=allowed|forbidden ...
mintmark mint [--server ...] [--json] --list-hosts | --list-types
```

- `--server`, else `MINTMARK_URL`; neither is a usage error naming both.
- Token: `MINTMARK_TOKEN`, else `--token-file`; both set is a usage error; neither sends no
  `Authorization` header. A token file must hold one line, the token; anything else is a
  usage error that never prints the file's content.
- `--ca-file`, else `MINTMARK_CA_FILE`: PEM certificates added to the system's.
- Plain HTTP is refused except to a loopback address, unless `MINTMARK_ALLOW_HTTP=1`. `MINTMARK_ALLOW_HTTP` must be unset or exactly `1`.
- `--secret` and `--comment` follow the [request rules](mint-api.md#request-body) exactly; `TYPE` and `SIZE` as
  `GET /v1/types` lists them (`hex:32`, `base64:32`, `alphanumeric:32`, ...); SIZE omitted is 32
  (bytes for base64, base64url and hex; characters for alphanumeric), the client's own default,
  which `--list-types` shows; uuid takes no SIZE. `--rotation allowed|forbidden` sets every secret; `--rotation NAME=...` one; a
  secret left without one, or set twice to different values, is a usage error naming it.
- `--repo`: the checkout the files are written into (default: current directory); must be the
  top of a Git checkout. The client never runs a Git command that writes.

## Steps

1. Parse and check locally (the request rules, duplicates, the service-name prefix rule is the minter's to judge
   and is not repeated). Any failure: exit 2, nothing sent.
2. Unless `--replace`: refuse (exit 2, nothing sent) when a target path already holds a file,
   the paths taken from the checkout's own `.mintmark/policy.yaml` template when it has one
   (unsigned is fine: this only saves a wasted mint). The minter's answer is checked again at
   step 6, so a checkout without a policy is still protected (exit 2, nothing written).
   Then, `--replace` or not, refuse (exit 2, nothing sent, `error.code` `identity_exists`) a
   secret whose identity is taken: a receipt anywhere in the checkout (the files Git would
   commit) that was minted for this host under this name, other than the file this request writes.
   That is a secret moved to another folder, such as a service moved to another host: minting the
   name again would make a second secret with the same identity, which `verify` refuses. The
   message names the file, and the fix is a new name mapped in compose
   (docs/operator-guide.md, "Reusing a name a secret moved away from"):

   ```text
   mintmark mint: MYAPP_DATA_KEY already exists for app-host-01 in hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops (moved there)
     hint: choose a new name and map it in compose: see docs/operator-guide.md, "Reusing a name a secret moved away from"
     nothing was sent to the minter
   ```

   A receipt that does not parse is left to `verify`. Without a checkout policy only a plain
   mint (no `--replace`, not a dry run) is refused here.
3. `POST /v1/mint` (one request; no retry). Network failure, TLS failure, a redirect, or a
   response that is not the API's JSON: exit 4.
4. A `4xx`/`5xx` with the API's error body: print its `error` and `detail` (filtered to
   printable characters) and the hint for that code; exit 1. A `401` with no token sent adds:
   "no token was sent: set MINTMARK_TOKEN or --token-file, or have your platform add the
   Authorization header".
5. Check the response. Any failure: exit 3, nothing written, the check named.
   Each receipt's `request_id` must be the answer's own and its `minted_at` within 15 minutes
   of the local clock, so an older genuine file and receipt cannot be replayed as this mint's.
   A path inside `.git` or `.mintmark`, or with a byte that is not ASCII, is refused; when the
   checkout has a policy, each path must be where its template puts the secret.
6. Write, update the index. A rename that fails after others
   succeeded, or an index that cannot be written after the files are, is exit 5,
   `written_incomplete`, with `error.code` `rename` or `index` and `files` listing what was
   written. A later run removes temporary files older than a minute that an interrupted run left.
7. Print the summary; exit 0.

`--dry-run` sends `dry_run: true`, prints the paths that would be written, writes nothing.
A path that already holds a file is marked `(would replace)` (`replaced: true` in `--json`).

## Exit status

| Status | Meaning |
|---|---|
| 0 | Minted and written (or the dry run passed, or the list printed) |
| 1 | Refused by the server |
| 2 | Invalid input or usage: nothing was sent |
| 3 | The response failed a check: nothing was written |
| 4 | Could not reach the server, or it did not answer as a minter |
| 5 | Files were written but the run did not finish (a rename or the index failed): `files` lists them |

## Output

Text (stdout):

```text
minted 3 secrets for app-host-02/myapp (request 3f1c...):
  hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops        rotation: forbidden
  hosts/app-host-02/secrets/myapp/MYAPP_JWT_SECRET.env.sops      rotation: allowed  (replaced)
  ...
index updated: hosts/app-host-02/secrets/mintmark.index
receipt signatures: checked against allowed_signers
next: run `mintmark verify`, then commit these files exactly as written
```

Errors (stderr): `mintmark mint: <what was wrong>` then `  hint: <what to do>`.

`--json` (stdout, one document, also on failure):

```json
{"result":"minted","request_id":"...","host":"app-host-02","service":"myapp","dry_run":false,
 "files":[{"name":"MYAPP_DATA_KEY","rotation":"forbidden","path":"...","receipt_path":"...","replaced":false}],
 "index":["hosts/app-host-02/secrets/mintmark.index"],"signatures_checked":true,
 "error":null}
```

`index` lists the indexes written or created (empty when none changed). `result` is one of
`minted`, `dry_run`, `refused`, `invalid`, `bad_response`, `unreachable`, `written_incomplete`;
on `bad_response` `error.code` names the failed check, on `written_incomplete` the step
(`rename` or `index`);
`error` is `null` or `{"code":"...","detail":"...","hint":"..."}`; with `identity_exists` it also
has `path` (the existing secret file) and `name`.

`--list-hosts`: each host, its path template, then the loaded policy's and `.sops.yaml`'s SHA-256
and signer. `--list-types`: each type with its size bounds and default. Both with `--json`.

## Never

- A value in any output, error or file other than the secret files themselves (the client never
  receives one).
- A token in any output, error, or the process's arguments.
