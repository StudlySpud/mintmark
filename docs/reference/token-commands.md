# `mintmark token` and the token store

The API tokens agents mint with, and the commands that issue, list, rotate and revoke them
Runbooks: the operator guide's "Issuing a token",
"Rotating a token" and "Revoking a token".

## Commands

```text
mintmark token create --name <name> --hosts <h1,h2,…> [--expires <dur> | --no-expiry]
                      [--config <file>] [--policy <file>] [--sops-config <file>] [--data-dir <dir>]
mintmark token list   [--json] [--data-dir <dir>]
mintmark token rotate [--expires <dur> | --no-expiry] [--config <file>] [--policy <file>]
                      [--sops-config <file>] [--data-dir <dir>] <name>
mintmark token revoke <id> | --all [--yes] [--data-dir <dir>]
```

- `--name`: `^[a-z0-9][a-z0-9-]{0,62}$`, held by at most one token that is not revoked. A
  name held: exit 1, naming the holder's id and `token rotate`. Once its token is revoked the name
  can be issued again; the new token has a new id, and ids are never reused.
- `--hosts`: 1 to 256 host names, comma-separated, no spaces, no duplicates; each must be named
  in the validly signed policy, loaded as `serve` loads it. Unknown host:
  exit 1, `"host <h> is not in the signed policy; sign the policy change first"`. No valid policy:
  exit 1 with the loader's reason.
- `--expires`: `<n>d`, `<n>h`, 1 hour to 3,650 days; default `365d`. `--no-expiry` and
  `--expires` together: refused.
- `create` prints, once:

  ```text
  token: mmk_tok_7Q2mX4pLr9WcK3vN8sYd1B_<43 characters>
  id: tok_7Q2mX4pLr9WcK3vN8sYd1B
  name: agent-cloud
  hosts: app-host-01, app-host-02
  expires: 2027-12-14T01:40:00Z
  This token is shown once. Store it now.
  ```

  When stdout is not a terminal, it gets the token alone, without the `token: ` label, so
  `TOKEN=$(mintmark token create …)` captures it; the rest goes to stderr. `--config`,
  `--sops-config` and `--data-dir` default as for `serve`; `--policy` (for `create` and `rotate`)
  to the first of `/config/policy.yaml` and `/repo/.mintmark/policy.yaml` that exists, so the
  reference deployment's mount needs no flag. The serial record is read
  (a policy `serve` would refuse is refused) and never written.
- `list` prints a table (`id`, `name`, `hosts`, `created`, `expires` or `never`, `last used` or
  `never`, `status`: `active`, `expired` or `revoked`), oldest first; `--json` gives the same as an
  array. Never a token or a hash.
- `rotate <name>`: under the lock, finds the token holding the name (none: exit 1), checks each of
  its hosts is still in the signed policy (one is not: exit 1, nothing changed), revokes it and
  adds a new token with the same name and hosts and the given expiry (default 365 days). Prints
  the new token as `create` does, plus `replaces: <old id>, now revoked`.
- `revoke <id>`: marks it revoked with the time; an unknown id or an already-revoked token: exit 1.
- `revoke --all`: lists the active tokens, asks `revoke all N tokens? [y/N]` (or `--yes`), revokes
  them all. With none active: says so, exit 0. Without a terminal and without `--yes`: exit 2,
  nothing changed. Declined: exit 1, nothing changed. This is the emergency stop.
- `create`, `rotate` and `revoke` refuse (exit 1) when run by a user other than the data directory's
  owner, the minter's user, since the files they wrote would be unreadable to the minter.
- Exit codes: 0 done; 1 refused (name taken, unknown host, no valid policy, unknown or revoked
  id, store unreadable, wrong user); 2 bad flags or arguments.
- Each command's `--help` names its runbook in the operator guide.

## `tokens.json`

```json
{"version":1,"tokens":[
 {"id":"tok_7Q2mX4pLr9WcK3vN8sYd1B","name":"agent-cloud","sha256":"<64 hex>","hosts":["app-host-01","app-host-02"],
  "created":"2026-12-14T01:40:00Z","expires":"2027-12-14T01:40:00Z","revoked":null}]}
```

`expires` is `null` for `--no-expiry`; `revoked` a time or `null`. Parsed strictly (unknown
fields, duplicate keys or ids or names fail: the minter is then not ready and the commands refuse,
never rewriting a file they cannot read). A `tokens.json` or `token-usage.json` writable by group
or others is refused the same way. A change that would make `tokens.json` larger than 8 MiB, or
`token-usage.json` larger than 4 MiB, fails and leaves the file as it was. Recovery: operator guide, "Recovering an unreadable token
store".

Id: `tok_` + 22 characters from `[A-Za-z0-9]` (131 random bits, so no id ever repeats, even after a token store is lost and started again), unique. Secret: 32 bytes from `crypto/rand`,
base64url without padding (43 characters). Token: `mmk_` + id + `_` + secret. `sha256`: hex of
SHA-256 over the whole token string.

## `token-usage.json`

`{"version":1,"last_used":{"tok_7Q2mX4pLr9WcK3vN8sYd1B":"2026-12-14T02:00:00Z"}}`, written by `serve` at most
once a minute and at shutdown, under `tokens.lock`.
