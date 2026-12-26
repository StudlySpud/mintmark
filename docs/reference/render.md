# The deploy step, `mintmark render`

What a deploy host runs before starting its services: the checks it repeats against the keys pinned
on the host, the host ledger ([ledger-format.md](ledger-format.md)), the `.env` it writes, and
`ledger accept`, `ledger init` and `ledger show`.

## Synopsis

```text
mintmark render --dir <folder> --out <file>
                [--service <service> [--include <dotenv secret file> ...]]
                [--repo <dir>] [--allowed-signers <file>] [--operator-signers <file>]
                [--ledger <file>] [--lock-timeout <duration>] [--init-ledger] [--json]
```

- `--repo` (default: the top of the Git checkout holding the current directory); `--dir` and
  `--include` are relative to the current directory and must lie inside the checkout.
- Pinned keys: `--allowed-signers` (default `/etc/mintmark/allowed_signers`) and
  `--operator-signers` (default `/etc/mintmark/operator_signers`). Either missing or
  unparseable: exit 2. A file inside the repository is refused (exit 2): trust is never read from
  the repository on a host.
- `--ledger` (default `/var/lib/mintmark/ledger.json`); lock `<ledger>.lock`. A missing ledger
  folder is exit 2 naming it; with `--init-ledger` `render` creates it, mode 0700.
- `--lock-timeout` (default `60s`, at most `10m`).
- `--out`: a regular file path whose folder exists; a symlink at the path is refused. An `--out`
  inside the checkout must be ignored by Git (`git check-ignore`), else exit 2 before the lock:
  "`<out>` is inside the repository and not ignored by Git", hint "add it to .gitignore, or write
  the .env outside the checkout". A plaintext output Git does not ignore could be committed. Verify
  also refuses a plaintext file named exactly `.env`; any other name (such as `mintmark.env`)
  relies on this check alone. A relative `--out` is judged from the folder `render` runs in. The temporary file `render` writes beside it,
  `.<name>.mintmark-tmp-*`, must be ignored too (it holds the values if `render` is stopped while
  writing), else exit 2 the same way, hint "add this line to .gitignore: *.mintmark-tmp-*".
- Needs `git` and `sops` on `PATH`; the host's age key is `sops`'s business.

## Steps (stop at the first failure)

1. Take the lock. Timeout: exit 2, naming the lock file and its holder's PID if the
   lock file records one.
2. Read the ledger. Missing without `--init-ledger`: exit 2 ("no ledger at <path>: on a new or
   rebuilt host run once with --init-ledger; otherwise restore it from backup"). Unparseable:
   exit 2. `--init-ledger` with a ledger present: the flag is ignored with a note.
3. Verify: every secret file under `--dir`, checks 1 to 6 and 8 to 11, plus every
   approval beside a file in scope and every deletion approval in the repository. Failure: exit 1.
4. Scope: without `--service`, every dotenv secret file under `--dir`; with it, the minted
   files under `--dir` whose receipt (or minted-file seal) names that service, plus each
   `--include` (which must be a sealed dotenv secret file). Then:
   - Nothing in scope, and no ledger entry, whatever its status, for the folder (with `--service`, for
     that service in it): exit 2, check `scope`. This is what a misspelled `--service` or a wrong
     `--dir` looks like. The message names the service and those with minted files there. An app with no
     secrets needs no `render` in its deploy.
   - Nothing in scope, but the ledger has such an entry: the last secret was removed. Goes on, and
     writes an empty `.env`.
   - Only `--include` files in scope, and no minted file of the service: goes on, with a note that says
     so and names the services that have minted files there. A service whose secrets are all
     hand-written deploys this way every time. **A misspelled `--service` with `--include` looks the
     same**: its `.env` lacks the service's minted secrets, and the note is the only sign.
   - A file whose path the ledger cannot record ([ledger-format.md](ledger-format.md)): exit 2, check
     `ledger`, naming the file.
   - A sealed YAML, JSON, INI or binary file is never in scope: step 3 checks its seal, and that is all.
     It is not decrypted or written anywhere, `--include` refuses it, and the ledger does not record it,
     so an older sealed version put back in the repository is not refused on the host.
5. Ledger rules for the secrets in scope. Refusal: exit 1, naming the secret,
   the rule, both content hashes, and the ways through (an approval: `mintmark accept <file>` on
   the operator's workstation; break glass: `mintmark ledger accept` with the refused render's
   own `--dir`, `--service` and `--include`, then the name, on this host, as the deploy user).
6. Decrypt each file in scope: the bytes step 3 verified go to `sops` on standard
   input (the path only as `--filename-override=<path>`), so a file changed on disk after verify
   never reaches the `.env`. `sops` failure: exit 2 with the file and `sops`'s filtered message.
   A value Docker Compose would change, even in the form step 8 writes (a `\n` (stored by `sops` as a
   line break), a quote at its start, a space or tab at either end, a space or tab before `#`, a `$` in
   a value that also holds `'` or ends with `\`), or whose meaning is ambiguous (`$$`, `${`): exit 1, check `compose-value`, naming the variable
   and the reason, never the value.
7. Refuse a name defined in two files (exit 1, both files named).
8. Write the ledger, once it has been read back (one that would be too large or unreadable: exit 2,
   check `ledger`, nothing written); then write `--out` atomically, mode 0600; release the lock; exit 0.

Nothing is written before step 8; a failure before it leaves the previous `.env` and ledger as
they were. The ledger goes first so that a failure between the two writes leaves the ledger ahead
of the host (the worst case is an extra refusal later), never a change the ledger did not see.
When only the `.env` cannot be written (exit 2, check `out`), the ledger already records the deploy and
any previous `.env` is unchanged: fix the cause and render the **same revision** again. An earlier
revision may be refused as a rollback, since the ledger has seen the newer one.

Each line of the `.env` is `NAME=value`, the value exactly as `sops` prints it, except that a value
holding a `$` is written in single quotes, `NAME='value'`, where Docker Compose takes the `$`
literally. The `.env` is for Compose: a reader that keeps the quotes, such as `docker run --env-file`,
would pass them to the app.

The `.env` is owned by the user running `render`, so run it as the user that runs Compose.

## Exit status

| Status | Meaning |
|---|---|
| 0 | Rendered |
| 1 | Refused: something in the repository failed a check, the ledger, or the duplicate rule |
| 2 | Could not run: arguments, tools, pinned files, ledger missing or unreadable, lock timeout, `sops` could not decrypt, nothing found for a service or folder this host has never deployed, the ledger or `.env` could not be written |

## Output

Text: one line per file rendered (path, names, "new", "unchanged", "moved", "re-signed" (same content, other receipt or seal details), "rotated", "rotated (approved)",
"accepted by hand"), one line per ledger entry this
render marked absent ("gone from the repository (kept in the ledger as absent)"), one line per
entry this run retired ("<NAME>  retired by its deletion approval: the name is free"), one line
per unused acceptance by hand it dropped (see below), then
`wrote <out> (<n> variables)`. `--json`: `{"result":"rendered"|"refused"|"error","out":...,
"files":[...],"retired":[...],"dropped_acceptances":[{"identity":...,"accepted_at":...}],
"failure":null|{"check":...,"path":...,"detail":...,"hint":...},"notes":[...],"ledger_saved":true|false}`.
`notes` are the notes text output prints on standard error, `[]` when there are none. `ledger_saved` is
whether this run saved the ledger.

A render that fails saves nothing, so its `retired` and `dropped_acceptances` are empty, and text ends
with "nothing was written: the previous .env and ledger are unchanged". The one exception is when only
the `.env` could not be written: the ledger is saved then (`"result":"error","ledger_saved":true`),
`retired` and `dropped_acceptances` say what it records, and text prints those lines and ends with "the
ledger was saved and records this deploy, but `<out>` was not written: any previous one is unchanged".

### Unused acceptances by hand are dropped

An acceptance by hand (`mintmark ledger accept`) passes one exact change, once. A render whose
scope covers that secret (its folder, and with `--service` its service or an `--include`d file)
and does not find the accepted content, because the repository now holds other content or no such
secret, drops it and prints `dropped an unused hand acceptance for <NAME> (accepted <time>)`.
So an acceptance left over from a change that was abandoned cannot pass that content if it comes
back later: that would need a fresh decision. A render that does not cover the secret leaves it
alone. There is no time limit.
Never a value.

## `mintmark ledger accept` (break glass)

```text
mintmark ledger accept --dir <folder> [--service <service> [--include <file> ...]]
                       [--repo <dir>] [--ledger <file>]
                       [--allowed-signers <file>] [--operator-signers <file>]
                       [--yes | --dry-run] <NAME | path of a sealed file>
```

Takes the lock, runs `render`'s steps 2 to 5 for that one secret, and refuses unless step 5
refused it (nothing to accept: exit 1). A NAME also finds a sealed dotenv file that defines it,
for the forbidden-name rule. Flags come before the NAME or path. Every refusal can be accepted by
hand, including a forbidden secret whose receipt now says `allowed`, which no signed approval
can pass. Shows the identity, the ledger's and the new content hash and
times, and the receipt's or seal's details; asks `Proceed? [y/N]` on a terminal (`--yes` skips;
neither and no terminal refuses). `--service` and `--include` give the same scope as the refused render. Records
`{identity, from_sha256, to_sha256, accepted_at}` in the ledger's
`accepted_by_hand` list; the next `render` that sees that exact content passes it, records it
as "accepted by hand at <time>", and removes the pending item. Exit status as `render`.

## `mintmark ledger init`

```text
mintmark ledger init [--ledger <file>]
```

Starts an empty ledger, mode 0600, on a new or rebuilt host, and its folder, mode 0700, if missing. Takes
the lock. Refuses, changing nothing, when there is already a file at that path (exit 1). Run it once by hand, as the
deploy user; `render --init-ledger` does the same as part of a first render. Neither belongs in a
deploy command: a lost ledger must stop the deploy.

## `mintmark ledger show`

```text
mintmark ledger show [--ledger <file>] [--json]
```

Prints the ledger (identities, hashes, rotation, times, status), no lock needed beyond a shared
read. For the operator, at the host.
