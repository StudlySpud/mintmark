# Contract: `mintmark verify`

The command-line interface of the verifier in this milestone (F14, F15, F48, F59, F66, FR-008 to
FR-016). Flags that later milestones add (`--operator-signers`, `--signed-by`, `--max-age`) are
not accepted yet: an unknown flag is a usage error.

## Synopsis

```text
mintmark verify [--base <ref>] [--allowed-signers <file>] [--allow-classic-recipients]
                [--json] [--repo <dir>] [<path> ...]
```

| Flag | Meaning |
|---|---|
| `--repo <dir>` | Repository root: the top of a Git checkout, never a directory inside one. Default: the current directory. Without `--base` it must hold `.sops.yaml`; with `--base`, `.sops.yaml` is read from the base. |
| `<path> ...` | Files or directories to check, relative to the root. Default: the whole repository, meaning the files Git would commit: tracked, and untracked but not ignored (F14). Narrows checks 1 to 6 and 10 only (research R9). Naming a secret file or its receipt checks both. |
| `--allowed-signers <file>` | The minter's public keys ([allowed-signers.md](allowed-signers.md)). Default: `.mintmark/allowed_signers` in the repository, read from the base ref with `--base`. On a deploy host: the pinned `/etc/mintmark/allowed_signers`. |
| `--base <ref>` | CI mode: trust files from `<ref>`, rotation protection, change summary (F59, F46). |
| `--allow-classic-recipients` | Accept classic X25519 recipients (F66). |
| `--json` | Machine-readable output on stdout instead of text. |

Flags come before paths. `--` ends flags. Each flag at most once.

## Exit status

| Status | Meaning |
|---|---|
| 0 | Verified |
| 1 | Verification failed: the repository breaks a check |
| 2 | Could not run: bad arguments, no repository or not a Git checkout, `--repo` below the top of the checkout, unreadable or unparseable trust file, unknown ref, shallow clone without the base, `git` missing |

## Checks, in order

| Id | What | Product spec |
|---|---|---|
| `env-plaintext` | No file named `.env` that is not a SOPS file | section 8, item 4 |
| `trust-files` | With `--base`: `.sops.yaml` and everything under `.mintmark/` unchanged from the base. The failure lists every other file the change touches, if any (a trust file changes alone) | F59 |
| `line-endings` | No CR in a secret file or receipt | F14 check 10, F60 |
| `pairing` | Every SOPS file has exactly one `.mint`; every `.mint` has its file; no `.seal` or `.accept` (not accepted until milestone 3) | F14 check 1 |
| `receipt` | Receipt parses strictly ([receipt-format.md](receipt-format.md)) | F11, F13, N3 |
| `signature` | Receipt signature valid for `mintmark/v1` by an allowed key whose entry lists `minted_by` as a principal | F14 check 2, F84 |
| `parse` | Dotenv secret file parses strictly ([secret-file.md](secret-file.md)) | F14 check 5, F65 |
| `content-hash` | Hash equals the receipt's `content_sha256` | F14 check 3 |
| `recipients` | Recipient set equals the `.sops.yaml` rule for the path; post-quantum only unless allowed | F14 check 4, F66, F29 |
| `names` | The file holds exactly one variable, the receipt's `name` | F14 check 6 |
| `duplicates` | No variable name in two dotenv secret files with the same recipient set | F14 check 9 |
| `rotation` | With `--base`: no forbidden secret given new content (including one replaced in the change, data-model.md Change, "Replacement"), or made `rotation: allowed`; no recipient lines rewritten for an unchanged set; no two files with the same `minted_for` and `name` | F14 check 7, F46, F67 |

The first failure ends the run. A non-dotenv SOPS file, or any SOPS file without a receipt,
fails `pairing`; there is no way to skip it.

## Output streams

The verdict, success or `FAILED`, goes to **stdout**, text or JSON. When verify could not run
(exit 2), text mode writes `mintmark verify: <reason>` to **stderr**, then `  hint: <what to do>`
where there is one (a shallow clone), and nothing to stdout;
JSON mode writes the `result: error` object to stdout. A flag the command line cannot parse is
reported on stderr in both modes, with the usage line. So a CI step can keep stdout as the
report and treat exit 2 as a broken setup rather than a failed check.

## Text output

On success without `--base`:

```text
verified: 12 secret files, 12 receipts
rotation check skipped: no --base given, so history was not compared (F48)
```

On success with `--base`:

```text
changes since origin/main (a1b2c3d):
  DELETED (rotation: forbidden)  app-host-01  MYAPP_DATA_KEY     was hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops
  added                          app-host-02  OTHER_API_KEY      hosts/app-host-02/secrets/other/OTHER_API_KEY.env.sops
  rotated                        app-host-01  MYAPP_JWT_SECRET
  re-keyed                       app-host-01  MYAPP_DB_PASSWORD
  moved                          app-host-01  MYAPP_SESSION_KEY  hosts/app-host-02/secrets/myapp/MYAPP_SESSION_KEY.env.sops, moved from hosts/app-host-01/secrets/myapp/MYAPP_SESSION_KEY.env.sops; minted for app-host-01
  deleted                        app-host-01  OLD_TOKEN          was hosts/app-host-01/secrets/myapp/OLD_TOKEN.env.sops
verified: 14 secret files, 14 receipts
```

Each line gives the kind of change, the host the secret was minted for (`minted_for`), its name,
then where it is: the path of an addition, the base path of a deletion, both paths of a move, and
both paths of a rotation that also changed path. Columns are padded to line up.

Deleted forbidden secrets come first; then added, rotated, re-keyed, moved, deleted, each sorted
by host then name. A secret both moved and re-keyed is listed as moved. With no changes to secret
files the summary is the line `changes since <ref> (<commit>):` followed by
`  no changes to secret files`.

On failure:

```text
FAILED rotation: hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops
  MYAPP_DATA_KEY for app-host-01 is rotation: forbidden at origin/main, and this change gives it
  new content. Changing it makes data encrypted with it unreadable. If this is deliberate, it
  needs the operator's signed approval (F83, not yet available).
```

A trust-file change bundled with other files:

```text
FAILED trust-files: .mintmark/allowed_signers
  trust file changed: needs operator review. This change modifies it; it differs from what is
  at origin/main.
  Trust files are read from the base, never from the change being checked, so a change to one
  cannot pass verify. The operator reviews it and merges it deliberately (F59).
  This change also touches 2 other files, which verify has not checked against the trust file
  being changed. Change trust files in a change of their own, then the rest:
    hosts/app-host-01/secrets/myapp/MYAPP_NEW.env.sops
    hosts/app-host-01/secrets/myapp/MYAPP_NEW.env.sops.mint
```

At most 20 files are listed, then "and N more".

The first line is always `FAILED <check id>: <path>`; the lines after it explain, and give a
hint where one exists (CRLF, F82's previous `.sops.yaml`, shallow clone). After a `rotation`
failure the complete summary follows, since it shows what the failure is part of; there, a
`rotation: forbidden` secret given new content is listed as `ROTATED (rotation: forbidden)`.
Failures of earlier checks print no summary, since history was not compared.

## JSON output (`--json`)

One JSON object on stdout, the same in all three outcomes:

```json
{
  "format": "mintmark-verify/v1",
  "result": "verified | failed | error",
  "base": { "ref": "origin/main", "commit": "a1b2c3d…" },
  "rotation_check": "done | skipped",
  "counts": { "secret_files": 14, "receipts": 14 },
  "changes": [
    { "kind": "deleted", "minted_for": "app-host-01", "name": "MYAPP_DATA_KEY",
      "service": "myapp", "rotation": "forbidden", "minted_by": "mint-01",
      "path": null, "from_path": "hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops" }
  ],
  "failure": { "check": "rotation", "path": "…", "message": "…", "hint": "…" }
}
```

- `base` is `null` without `--base`; `changes` is then `null` and `rotation_check` is `skipped`.
  With `--base`, `changes` is also `null` and `rotation_check` `skipped` when a check before
  `rotation` failed, since history was not compared; `changes` is `[]` when there are no changes
  to secret files.
- A `rotated` entry's `rotation` is `forbidden` when the base's receipt says so, whatever the new
  receipt says: the base's setting is the one that protects it.
- `kind` is one of `added`, `rotated`, `rekeyed`, `moved`, `deleted`, ordered as in the text
  output (deleted forbidden secrets first).
- `path` is the file's path in the change (`null` for a deletion); `from_path` its path at the
  base (`null` for an addition).
- `failure` is `null` on success. With `result: error` (exit 2), `failure.check` is `usage`.
- New fields may be added within `mintmark-verify/v1`; none is removed or changes meaning.

## Never

- `verify` never decrypts, never reads a private key, never makes a network connection (F15),
  and never prints a secret file's values, encrypted or not.
- It never writes to the repository or the Git object store.
