# `mintmark verify`

The command-line interface of the verifier, as built in milestones 2 and 3. Flags that later milestones add (`--max-age`) are not accepted
yet: an unknown flag is a usage error.

## Synopsis

```text
mintmark verify [--base <ref> --repository <owner/name>] [--allowed-signers <file>] [--operator-signers <file>]
                [--policy <file>] [--allow-classic-recipients] [--json] [--repo <dir>]
                [<path> ...]
mintmark verify --staged [--base <ref> --repository <owner/name>] [--allowed-signers <file>]
                [--operator-signers <file>] [--policy <file>] [--allow-classic-recipients]
                [--json] [--repo <dir>]
mintmark verify --signed-by <fingerprint> [--operator-signers <file>] [--policy <file>]
                [--json] [--repo <dir>]
```

| Flag | Meaning |
|---|---|
| `--repo <dir>` | Repository root: the top of a Git checkout, never a directory inside one. Default: the current directory. Without `--base` it must hold `.sops.yaml`; with `--base`, `.sops.yaml` is read from the base. |
| `<path> ...` | Files or directories to check, relative to the root. Default: the whole repository, meaning the files Git would commit: tracked, and untracked but not ignored. Narrows checks 1 to 6 and 10 only. Naming a secret file or its receipt checks both. |
| `--allowed-signers <file>` | The minter's public keys ([allowed-signers.md](allowed-signers.md)). Default: `.mintmark/allowed_signers` in the repository, read from the base ref with `--base`. On a deploy host: the pinned `/etc/mintmark/allowed_signers`. Without `--base`, a repository that has operator signers and no `allowed_signers` yet is checked with no minter key trusted, and a note says so; once it holds a receipt, that is exit 2. |
| `--operator-signers <file>` | The operator's public keys ([operator-signers.md](operator-signers.md)). Default: `.mintmark/operator_signers` in the repository, read from the base with `--base`. On a deploy host: the pinned `/etc/mintmark/operator_signers`. If there is none, the operator check is skipped and said so, and every seal and approval fails. A file named with the flag that is missing is exit 2. |
| `--policy <file>` | The policy check 8 checks. Default: `.mintmark/policy.yaml` when present. `MINTMARK_POLICY` is **not** read, so CI's result never depends on a workstation setting. |
| `--staged` | Check the files staged for the next commit, see [below](#staged-mode---staged). Takes no paths and not `--signed-by`. |
| `--signed-by <fingerprint>` | List mode, see [below](#list-mode---signed-by). |
| `--base <ref>` | CI mode: trust files from `<ref>`, rotation protection, change summary. Needs `--repository`. |
| `--repository <owner/name>` | The repository being checked, from the CI system (`"$GITHUB_REPOSITORY"`), never from the change. A policy naming another repository fails check 8. Required with `--base`, optional otherwise. |
| `--allow-classic-recipients` | Accept classic X25519 recipients. |
| `--json` | Machine-readable output on stdout instead of text. |

Flags come before paths. `--` ends flags. Each flag at most once.

## Exit status

| Status | Meaning |
|---|---|
| 0 | Verified |
| 1 | Verification failed: the repository breaks a check |
| 2 | Could not run: bad arguments, unresolved merge conflicts in the index (`--staged`), no repository or not a Git checkout, `--repo` below the top of the checkout, unreadable or unparseable trust file (including the operator signers), a key in both the minter's and the operator's signers file (invariant 7), unknown ref, shallow clone without the base, `git` missing |

## Checks, in order

| Id | What |
|---|---|
| `env-plaintext` | No file named `.env` that is not a SOPS file |
| `trust-files` | With `--base`: `.sops.yaml` and everything under `.mintmark/` unchanged from the base, **except** that `.sops.yaml` and the policy (with their `.sig` files) may change when each changed file carries a valid signature by an operator key **from the base**. Changes to `allowed_signers` or `operator_signers` always fail. The failure lists every other file the change touches, if any (a trust file changes alone) |
| `operator-signatures` | Check 8: `.sops.yaml.sig` and, when there is a policy, `policy.yaml.sig` verify against the operator keys in use (the base's with `--base`), judged at the current time; the policy passes every check in [policy-format.md](policy-format.md) against the `.sops.yaml` in use. `.sops.yaml`'s SHA-256 equals the policy's `sops_config_sha256`; with `--repository`, the policy's `repository` equals it exactly; with `--base`, a policy changed from the base has a `serial` greater than the base's (a policy absent from the base may have any), a base policy that does not parse or is a symbolic link fails, and a `--policy` outside the repository fails, having no base to compare with. With `--base`, only the policy named (by default `.mintmark/policy.yaml`) is ordered: a `--policy` naming another file in the repository is compared with that file in the base. Policy warnings are printed and never fail. Skipped, and said so, without operator signers |
| `line-endings` | No CR in a secret file, receipt, seal, approval, policy or `.sig` file |
| `pairing` | Every SOPS file has exactly one of a `.mint` (dotenv `.env.sops` files only) or a `.seal` (a hand-written file's seal, or a minted file's minted-file seal, [seal-format.md](seal-format.md)); every `.mint`, `.seal` and `.accept` has its file; a `.delete` file under `.mintmark/deleted/` parses ([deletion-approval-format.md](deletion-approval-format.md)) |
| `receipt` | Receipt parses strictly ([receipt-format.md](receipt-format.md)) |
| `seal` | Seal parses strictly ([seal-format.md](seal-format.md)) |
| `approval` | Approval parses strictly and names its own file ([approval-format.md](approval-format.md)) |
| `signature` | Receipt signed for `mintmark/v1` by an allowed key whose entry lists `minted_by`, valid at `minted_at`; seal and approval signed by an operator key whose entry lists `sealed_by` / `accepted_by`, valid at `sealed_at` / `accepted_at`; a minted-file seal in namespace `mintmark-seal-minted/v1`, a deletion approval in `mintmark-delete/v1`. A security-key signature must have the user-presence flag set. Operator keys never verify a receipt, nor minter keys a seal |
| `parse` | Dotenv secret file parses strictly ([secret-file.md](secret-file.md)); a sealed one may hold encrypted comment lines; other formats' SOPS metadata is read with SOPS's own stores, and their values are not looked at: `seal` and `edit` list or refuse readable ones ([operator-commands.md](operator-commands.md#mintmark-seal)) |
| `content-hash` | Hash equals the receipt's or seal's `content_sha256` (dotenv: the content hash of [secret-file.md](secret-file.md); other formats: the whole file) |
| `recipients` | Recipient set equals the `.sops.yaml` rule for the path; post-quantum only unless allowed. When check 8 verified a policy, a file anywhere under a host's directory (the template up to `{host}/`) must also have exactly that host's recipients (those of its sample path), whichever rule the path matches first |
| `names` | A minted file holds exactly one variable, the receipt's `name`; a sealed dotenv file's names equal its seal's `names` |
| `duplicates` | No variable name in two dotenv secret files with the same recipient set |
| `rotation` | With `--base`: no forbidden secret given new content without a matching approval signed by a base operator key, and none made `rotation: allowed` even with one; no secret given a receipt minted before the one it replaces (a rollback, or a value replayed from history) without such an approval; no forbidden secret deleted without a matching deletion approval ([deletion-approval-format.md](deletion-approval-format.md)); a minted-file seal only in place of the base's receipt at the same path, or unchanged from the base; no recipient lines rewritten for an unchanged set; no two files with the same `minted_for` and `name` |
| `index` | Check 11: every secrets index (`mintmark.index`) lists exactly the secret files under its folder with their content hashes, and no index is deleted while its folder holds secret files that no other index lists ([index-format.md](index-format.md)). Runs in every mode |

When `.sops.yaml` changes under the `trust-files` exception, `recipients` uses the **changed**
`.sops.yaml`, and the "previous `.sops.yaml`" hint compares against the base's.

The first failure ends the run. A SOPS file with neither a receipt nor a seal fails `pairing`;
there is no way to skip it.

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
operator check done: seals checked against the operator signers
  .sops.yaml signed by alice (SHA256:…)
  policy signed by alice (SHA256:…)
verified: 12 secret files, 10 receipts, 2 seals
rotation check skipped: no --base given, so history was not compared
```

On success with `--base`:

```text
changes since origin/main (a1b2c3d):
  ROTATED (rotation: forbidden, approved: re-encrypting the store)  app-host-02  MYAPP_DATA_KEY
  DELETED (rotation: forbidden)  app-host-01  MYAPP_DATA_KEY     was hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops
  added                          app-host-02  OTHER_API_KEY      hosts/app-host-02/secrets/other/OTHER_API_KEY.env.sops
  rotated                        app-host-01  MYAPP_JWT_SECRET
  re-keyed                       app-host-01  MYAPP_DB_PASSWORD
  moved                          app-host-01  MYAPP_SESSION_KEY  hosts/app-host-02/secrets/myapp/MYAPP_SESSION_KEY.env.sops, moved from hosts/app-host-01/secrets/myapp/MYAPP_SESSION_KEY.env.sops; minted for app-host-01
  deleted                        app-host-01  OLD_TOKEN          was hosts/app-host-01/secrets/myapp/OLD_TOKEN.env.sops
  changed  sealed    hosts/app-host-01/.env.sops
verified: 14 secret files, 14 receipts
```

When the change alters `.sops.yaml` or the policy and is accepted because an operator key from
the base signed it, a prominent block after the summary lists those files. A signature is
not bound to a version, so an older signed file restored from history is accepted too: read the
diff of every file listed.

```text
TRUST FILES CHANGED, accepted because an operator key from the base signed them. Review them: a
signed file can also be an older version restored from history:
  .sops.yaml
```

Without operator signers, the line `operator check skipped: no operator signers (.mintmark/operator_signers), so no seal or
approval can be trusted` replaces the operator lines. Each line gives the kind of change, the host the secret was minted for (`minted_for`), its name,
then where it is: the path of an addition, the base path of a deletion, both paths of a move, and
both paths of a rotation that also changed path. Columns are padded to line up.

Sealed files are listed by path, with the kinds `added`, `changed` (new content with a valid
seal), `re-keyed`, `moved` and `deleted`. Approved forbidden changes come first, then deleted
forbidden secrets; then added, rotated, re-keyed, moved, deleted, each sorted
by host then name. A secret both moved and re-keyed is listed as moved. A secret is matched
across the two sides by `minted_for` and `name`. A new one replaces a base secret that is gone
from the change when its file takes that secret's path (a re-mint after a move, whose receipt
names the new host), or, for a `rotation: forbidden` secret, when it has the same `name` under
any host and service. It is then listed as `rotated`; a replaced forbidden secret needs an
approval, which `mintmark accept` writes for it, and its new receipt must still say
`rotation: forbidden`. Deleting a forbidden secret in one change and minting it
elsewhere in a later one is not caught by CI, which sees one change at a time: the first change
lists the deletion prominently. With no changes to secret
files the summary is the line `changes since <ref> (<commit>):` followed by
`  no changes to secret files`.

On failure:

```text
FAILED rotation: hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops
  MYAPP_DATA_KEY for app-host-01 is rotation: forbidden at origin/main, and this change gives it
  new content. Changing it makes data encrypted with it unreadable. If this is deliberate, it
  needs the operator's signed approval: mintmark accept.
```

A trust-file change bundled with other files:

```text
FAILED trust-files: .mintmark/allowed_signers
  trust file changed: needs operator review. This change modifies it; it differs from what is
  at origin/main.
  Trust files are read from the base, never from the change being checked, so a change to one
  cannot pass verify. The operator reviews it and merges it deliberately.
  This change also touches 2 other files, which verify has not checked against the trust file
  being changed. Change trust files in a change of their own, then the rest:
    hosts/app-host-01/secrets/myapp/MYAPP_NEW.env.sops
    hosts/app-host-01/secrets/myapp/MYAPP_NEW.env.sops.mint
```

At most 20 files are listed, then "and N more".

The first line is always `FAILED <check id>: <path>`; the lines after it explain, and give a
hint where one exists (CRLF, the previous `.sops.yaml`, shallow clone). After a `rotation`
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
  "operator_check": "done | skipped",
  "counts": { "secret_files": 14, "receipts": 14, "seals": 0, "approvals": 0 },
  "changes": [
    { "kind": "deleted", "minted_for": "app-host-01", "name": "MYAPP_DATA_KEY",
      "service": "myapp", "rotation": "forbidden", "minted_by": "mint-01",
      "path": null, "from_path": "hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops",
      "sealed": false, "approval": null }
  ],
  "failure": { "check": "rotation", "path": "…", "message": "…", "hint": "…" },
  "trust_changes": [".sops.yaml"]
}
```

- `base` is `null` without `--base`; `changes` is then `null` and `rotation_check` is `skipped`.
  With `--base`, `changes` is also `null` and `rotation_check` `skipped` when a check before
  `rotation` failed, since history was not compared; `changes` is `[]` when there are no changes
  to secret files.
- A `rotated` entry's `rotation` is `forbidden` when the base's receipt says so, whatever the new
  receipt says: the base's setting is the one that protects it.
- `sealed` is true for a hand-written, sealed file; its `minted_for`, `name`, `service`,
  `rotation` and `minted_by` are then `null`. `approval` is `{"reason": "…", "accepted_at": "…"}`
  for an approved forbidden change, else `null`.
- `kind` is one of `added`, `rotated`, `changed` (sealed files only), `rekeyed`, `moved`,
  `deleted`, ordered as in the text
  output (deleted forbidden secrets first).
- `path` is the file's path in the change (`null` for a deletion); `from_path` its path at the
  base (`null` for an addition).
- `trust_changes` lists the trust files the change alters that were accepted because an operator
  key from the base signed them: `[]` when there are none, and `null` without `--base` or
  when the run failed before the trust-file check finished (the answer is then unknown).
- `failure` is `null` on success. With `result: error` (exit 2), `failure.check` is `usage`.
- New fields may be added within `mintmark-verify/v1`; none is removed or changes meaning.

## Staged mode (`--staged`)

`mintmark verify --staged` checks what the next commit will hold: every path in Git's index, with
its content read from Git's object store. The working tree is never read, so a change made after
`git add` is not seen, and verify writes nothing to the repository. Every check runs as without
it, trust files included (read from the index, or from the base with `--base`); with `--base`,
the change compared is base to index.

- `--base HEAD` in a repository with no commits yet has nothing to compare with: verify checks
  the index with no base and says so on stderr, in text and JSON mode alike.
- An index with unresolved merge conflicts is exit 2: `the index has unresolved merge conflicts`.

It is made for a pre-commit hook, which catches a bad secret file before it is committed rather
than in CI ([examples/integration/pre-commit](../../examples/integration/pre-commit)):

```sh
mintmark verify --staged --base HEAD --repository acme/infra
```

## List mode (`--signed-by`)

`mintmark verify --signed-by <fingerprint>` lists the policy, `.sops.yaml` and every seal and approval
whose signature was made by the key with that fingerprint (as `ssh-keygen -l` prints it), whether or
not the key is trusted, and says whether each signature verifies against the operator signers.
It runs no checks and exits 0; use it before retiring or revoking an operator key.

```text
  policy      .mintmark/policy.yaml (verifies)
  sops-config .sops.yaml (verifies)
  seal        hosts/app-host-01/.env.sops.seal (does not verify against the operator signers)
3 files are signed by SHA256:…
```

With `--json`:

```json
{ "format": "mintmark-signed-by/v1", "fingerprint": "SHA256:…",
  "files": [ { "path": ".sops.yaml", "kind": "sops-config", "verifies": true } ] }
```

`kind` is `policy`, `sops-config`, `seal` or `approval`; `files` is `[]` when the key signed nothing.

## Changes reported with `--base`

Besides new, rotated, moved, re-keyed and deleted files, the change summary and the JSON
`changes[].kind` show:

| Summary label | `kind` | When |
|---|---|---|
| `APPROVED DELETION (rotation: forbidden, by <who>: <reason>)` | `deleted_approved` | a forbidden secret deleted with a matching deletion approval |
| `VOUCHED FOR BY THE OPERATOR (receipt replaced, by <who>)` | `vouched` | a receipt replaced by the operator's minted-file seal |
| `ROTATED (rotation: <the secret's rotation>, approved: <reason>)` | `rotated` with `approval` | a forbidden rotation or a rollback with a matching `.accept` |

Both of the first two are listed first. A consumer tells an approved change, an approved deletion
and a vouch apart by `changes[].kind`, never by `approval` being non-null: all three carry one.

## Never

- `verify` never decrypts, never reads a private key, never makes a network connection,
  and never prints a secret file's values, encrypted or not.
- It never writes to the repository or the Git object store.
