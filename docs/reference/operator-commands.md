# Operator commands: command-line contract

The operator's commands, added in milestone 3. Each is a subcommand of the one binary. The runbook for each is
in the [operator guide](../operator-guide.md).

## Shared rules

- **Flags** come before arguments; `--` ends flags; each flag at most once; an unknown flag is a
  usage error (exit 2), as for `verify`.
- **Exit status**: 0 done or nothing to do; 1 refused, failed a check, declined at the prompt, or
  the closing `verify` failed; 2 could not run (bad arguments, not a repository, a tool missing,
  an unreadable or unparseable input).
- **Repository**: commands that work on a repository take `--repo <dir>` (default: current
  directory), which must be the top of a Git checkout, as for `verify`. They never run a Git
  command that writes, and never commit.
- **Policy**: `--policy <file>`, else `MINTMARK_POLICY`, else `.mintmark/policy.yaml`. The path
  used is printed first. `verify` is the exception: it never reads `MINTMARK_POLICY`
  ([verify.md](verify.md)).
- **Signing key**: `--key <file>`, else `MINTMARK_OPERATOR_KEY`; passed to `ssh-keygen -f` and
  never opened. It may name a private key file or, with the key in `ssh-agent` or
  on a security key, its `.pub`. Commands that sign fail with exit 2 when neither is set.
- **Operator name**: commands that write a seal or an approval look the signing key up in
  the operator signers (`--operator-signers <file>`, default the repository's
  `.mintmark/operator_signers`) and write the first principal of its entry as `sealed_by` or
  `accepted_by`. The public key is read from the file `--key` names when it is a `.pub`, else from
  `<key>.pub` beside it, else from `ssh-keygen -y -f <key>` (which reads the key itself, never
  Mintmark). A key with no entry is refused with exit 2 before anything is signed: its signature
  would not verify.
- **Confirmation**: commands that sign, re-key or move show a plan and ask `Proceed? [y/N]` on the
  terminal; `--yes` skips the question; without a terminal and without `--yes` they refuse before
  changing anything; `--dry-run` shows the plan, changes nothing and exits 0.
- **Closing check**: commands that change secret files end by running `verify` on the repository
  (without `--base`) and printing its verdict.
- **Output** names files, hosts, variable names, recipients and fingerprints; never a value
 .
- **Files they rewrite** (a seal, signature, approval, trust file or secrets index) keep their mode; a new
  one is 0644. As root, a seal, signature, approval or trust file also keeps its owner and group, or the
  command fails. As anyone else, one that another user owns becomes yours when it keeps its group and the
  group can read it, as in a checkout shared through a group; otherwise the command fails and the file is
  left as it was.
- **`--help`** names the runbook in the operator guide for the command.

## `mintmark policy check`

```text
mintmark policy check [--repo <dir>] [--policy <file>] [--sops-config <file>]
                      [--operator-signers <file> | --data-dir <dir>]
```

Parses the policy and applies every check ([policy-format.md](policy-format.md)), reporting all
errors and warnings. `--sops-config` defaults to `.sops.yaml` in the repository. With operator
keys (`--operator-signers`, `--data-dir`, or the repository's `.mintmark/operator_signers` when
present), also checks `policy.yaml.sig` and `.sops.yaml.sig` and prints, for each, the name and
fingerprint of the entry whose key signed it; otherwise says the signatures were not
checked. Exit 0 with warnings only, 1 with any error.

## `mintmark sign`

```text
mintmark sign [--repo <dir>] [--policy <file>] [--key <file>] [--operator-signers <file>]
              [--yes | --dry-run] ([--all-seals] [--all-approvals] | <file> ...)
```

Recognises each file: the policy in use or any file named `policy.yaml` (namespace
`mintmark-policy/v1`, writes `<file>.sig`), `.sops.yaml` (`mintmark-sops/v1`, writes
`.sops.yaml.sig`), a `*.seal` (`mintmark-seal/v1`, replaces only its signature), a `*.accept`
(`mintmark-accept/v1`, keeps every field but `accepted_by`). Any other file:
exit 2, nothing signed. A file given twice is signed once. Given the policy, it also signs
`.sops.yaml`, and first rewrites two lines of the policy: `serial` to one more than its value
(1 when it has none) and `sops_config_sha256` to the hash of the `.sops.yaml` it signs, keeping
every other byte, comments included, and the file's mode; both changes are in the plan.
A policy that is a symbolic link is refused. Given `.sops.yaml` without the policy, it refuses:
the two are signed together. It runs `policy check` on the policy as it will write it and
signs nothing if that fails. `--all-seals` re-signs every seal in the repository
and `--all-approvals` every approval. A seal or approval is re-signed only if its
current signature verifies against the operator signers: re-signing would otherwise vouch for
something no trusted key made, so it is refused and nothing is signed. A re-signed approval
keeps `accepted_at`, so it is still judged at its original time. One `ssh-keygen` run, and with a security key one touch, per file.

## `mintmark operator-key`

```text
mintmark operator-key add [--data-dir <dir>] [--name <principal>] "<public key line>"
mintmark operator-key list [--data-dir <dir>] [--json]
mintmark operator-key remove [--data-dir <dir>] <fingerprint>
```

Works on `<data-dir>/operator_signers` ([operator-signers.md](operator-signers.md)); the
directory must exist; `--data-dir` defaults to `/data`. `list` prints fingerprint, type, principal
and comment per key. `remove` of an unknown fingerprint fails; `remove` of the last key succeeds
with a warning that a minter would serve nothing (spec edge case). No prompt: these run inside
the container with `docker exec`.

## `mintmark trust add-operator`

```text
mintmark trust add-operator [--name <principal>] [--yes] --out <file> "<public key line>"
```

Shows the key's type and fingerprint, asks for confirmation, then adds the entry to `<file>`,
creating it if missing. Its directory must exist, except `.mintmark` at the top of a Git checkout,
which is made. Used on deploy hosts and, by hand, for
the repository's `.mintmark/operator_signers`.

## `mintmark trust add`

```text
mintmark trust add --server <url> --out <file> [--fingerprint <SHA256:...>]
                   [--ca-file <file>] [--allow-http] [--dry-run]
```

1. Server URL rules as the mint client. `GET /v1/signing-key`, no
   token, no proxy redirect followed; parse strictly (`name`, `public_key`, `fingerprint`,
   `allowed_signers`; the fingerprint must be the key's, and the line must be exactly
   `<name> namespaces="mintmark/v1" <public_key>`). Anything else: exit 2.
2. Print `name`, key type and fingerprint, and "check these match `mintmark signing-key show` run
   on the minter's own host".
3. `--fingerprint` given: must equal exactly (else exit 1, both shown). Not given: on a terminal,
   the plan and `Proceed? [y/N]` (as the operator commands ask; `y` or `yes` adds, anything else
   is exit 1); otherwise refuse before anything is fetched (exit 2, naming `--fingerprint`).
   `--dry-run` needs neither: it shows the plan and stops.
4. When `--out` already holds exactly the line the minter gives: nothing to do, exit 0, so a
   setup script can run again. Refuse (exit 1) when the key is there in another line, or the
   name is used by another key there.
5. Append the line atomically (new file 0644, an existing file keeps its mode; its folder must
   exist, or be `.mintmark` at the top of a Git checkout, which is made; a file that does not parse as allowed_signers is never rewritten, exit 2). `--dry-run`
   stops before. The file is read again just before writing; if it changed meanwhile, nothing
   is written (exit 2, "run again"). A symbolic link at `--out` is refused (give the real path);
   an existing file keeps its owner and group. The request goes through `HTTPS_PROXY`/`NO_PROXY` like the mint client's.

Exit status as the operator commands: 0 added, 1 refused, 2 could not run.

## `mintmark seal`

```text
mintmark seal [--repo <dir>] [--key <file>] [--operator-signers <file>]
              [--yes | --dry-run] (--all | <file> ...)
```

For each file: refuses one with a `.mint` receipt, and one that would fail verify's `recipients`, `parse` or `duplicates` check, or that holds a readable value it should not (below); leaves a file whose seal already matches unchanged; otherwise writes and signs
`<file>.seal` ([seal-format.md](seal-format.md)). `--all` lists every SOPS file in the repository
with neither a receipt nor a seal and seals them after one confirmation. Decrypts nothing.

**Readable values.** A dotenv file with any value that is not encrypted is refused. In a YAML, JSON or
INI file:

- The plan lists what SOPS leaves readable on purpose, `readable in Git: smtp.note_unencrypted`: each key
  ending `_unencrypted`, which stands for everything under it, and a comment that is not encrypted.
  The file is sealed: the operator sees the names before confirming.
- Any other readable value is refused, naming its key: `not encrypted: smtp.password`. `sops` cannot
  decrypt such a file. Empty strings, nulls and empty lists and maps are not counted: SOPS leaves them
  as they are.

At most 20 keys are listed, then how many more there are. A value or a comment's text is never shown. A
file whose seal already matches is not looked at again.

`seal --minted --since <date> [--confirm-sha256 <hash>] [--base <ref>] <file>` replaces a minted
file's receipt with a minted-file seal, after the minter's signing key may have been copied: see
[seal-format.md](seal-format.md), "Minted-file seal".

## `mintmark accept`

```text
mintmark accept [--repo <dir>] [--base <ref>] [--key <file>] [--operator-signers <file>]
                [--reason <text>] [--yes | --dry-run] <file>
```

Compares `<file>` with the base (`--base`, default `refs/heads/main`, the local branch `main` by its full name, which no tag can stand in for): for a minted file, by its receipt's
`minted_for` and `name`; for a sealed file, by path. Refuses when no approval is needed (unchanged,
or neither a forbidden change nor a rollback). Shows the identity, both content hashes and both
receipt or seal times, asks for the reason on the terminal unless `--reason` is given, confirms,
writes `<file>.accept` ([approval-format.md](approval-format.md)), and brings the file's folder
`mintmark.index` up to date (a rollback restores a file the index does not list yet).

Given a minted `rotation: forbidden` file that the working tree deletes (present at the base, gone
here), it writes the deletion approval instead,
`.mintmark/deleted/<minted_for>/<NAME>.delete`
([deletion-approval-format.md](deletion-approval-format.md)), removes a `<file>.accept` or
`<file>.seal` left beside the deleted file (listed in its plan), and takes the file out of its
folder's `mintmark.index`. A short base name must name exactly one branch
or remote-tracking branch; a tag is named in full. When the local base branch
is not the same commit as its upstream (or `refs/remotes/origin/<branch>`) as last fetched, a
warning names both and the command goes on.

## `mintmark index`

```text
mintmark index [--repo <dir>] [<folder> ...]
```

Rewrites the secrets index of each folder named, from the secret files under it, creating it where
there is none; with no folder, every index in the repository ([index-format.md](index-format.md)).
`mint`, `move`, `rekey` and `seal` keep indexes up to date themselves.

## `mintmark edit`

```text
mintmark edit [--repo <dir>] [--key <file>] [--operator-signers <file>] [--dry-run] <file>
```

Steps, in order. Needs a terminal on standard input, except with `--dry-run`. Refuses a file with a `.mint`.
Runs `sops edit` with the terminal attached; `sops`'s "unchanged" (exit 200) leaves the file and
seal alone and exits 0. A new path is created through `sops edit` with the rule `.sops.yaml` gives
it. After a change, runs the `seal` checks, the one for readable values included, and, for a dotenv file, has `sops` decrypt it once in
memory to refuse a value Docker Compose would change (the list is in
[render](render.md#steps-stop-at-the-first-failure), step 6; the message names the variable and the
reason, never the value), then seals; if they fail, the file is left as `sops`
wrote it, unsealed, and the command exits 1 naming the problem. Readable keys are listed after `sealed
<file>`. Before it runs `sops`, it checks that it can write the file and its seal, and otherwise exits 2 with nothing
changed. `--dry-run` shows whether it would edit or create the file and seal
it, runs neither `sops` nor `ssh-keygen`, and exits 0.

## `mintmark rekey`

```text
mintmark rekey [--repo <dir>] [--policy <file>] [--key <file>] [--operator-signers <file>]
               [--yes | --dry-run]
```

Steps, in order; an interrupted run is resumed as described under "Resuming" below:

1. `policy check` against the edited `.sops.yaml`, on the policy as rekey would sign it (the
   serial it shows is the one it will have if signed); stop on any error.
2. Plan: per host, recipients added and removed; the minted and sealed files whose recipients
   differ from their rule; which sealed files are not dotenv (each needs a touch); whether
   `.sops.yaml` and the policy will be signed: both together, whenever either no longer
   matches its signature or the policy does not name `.sops.yaml`'s hash, with the policy's next
   `serial`. Confirm.
3. Sign `.sops.yaml` and the policy, writing the policy's new `serial` and hash first and
   signing exactly the bytes checked in step 1.
4. `sops updatekeys` each listed file; save, re-key and re-seal each sealed non-dotenv one.
5. `verify`; summary.
6. A reminder: the minter encrypts to the old recipients until it loads the new
   `.sops.yaml`; in this milestone, check it by hand.
7. Only when a recipient was removed from a file: what its key can still open, and the steps that shut
   it out, in order. `rekey` keeps each file's data key, so for each sealed file it prints the
   `sops rotate ... && mintmark seal ...` line to paste, and it names each minted file to replace. A
   run that stops halfway prints this too, for every file in its plan: the next run no longer sees the
   recipients of the files already done. `rekey` never makes a new data key itself.

A second run with nothing to do prints "nothing to re-key" and exits 0.

## `mintmark move`

```text
mintmark move [--repo <dir>] [--policy <file> | --path-template <tmpl>] [--key <file>]
              [--operator-signers <file>] [--yes | --dry-run] <source> --to <host>
```

Steps, in an order a second run can finish (copy, re-key, re-seal, remove the source). `<source>` is a secret
file or a directory of them. The destination host must be in the policy, and its sample path must
match a `.sops.yaml` rule. Refuses: a hand-written `.env.sops` as source (or found in a source
directory); a name that would appear twice on the destination host; a destination path that
already holds a different file; two sources with the same destination, even if they hold the same
content (move or rename one first). A refusal changes nothing, and `--dry-run` gives it too. A file
that appears at a destination after the plan was made is never overwritten: the move stops, naming it
and the files already moved; move or remove it, then run `move` again. Each file's receipt, seal and approval move with it unchanged;
sealed non-dotenv files are re-sealed. Prints the secrets moved, which are `rotation: forbidden`,
and each one's `minted_for`. Compose files are not touched. For each sealed file that lost a
recipient, normally the source host, it prints the `sops rotate` line as `rekey` does; a minted
file's value never changes in place, so there it says nothing.

## Resuming

`rekey` and `move` can be run again after an interruption and finish the work. Re-keying a
sealed file that is not dotenv changes the file and so its seal: before `sops updatekeys` runs on
one, its current ciphertext is saved outside the repository, under
`$XDG_STATE_HOME/mintmark/pending/` (default `~/.local/state/mintmark/pending/`), and deleted
once the new seal is written. On the next run, such a file whose seal no longer matches is
re-sealed only if the saved copy shows it differs in nothing but its recipients; otherwise the
command stops, names the file, and asks the operator to check it and seal it with `mintmark seal`.
The copy holds ciphertext only. Receipts and dotenv seals need no copy: their hash leaves out the
recipient lines.

A `move` interrupted once its last source is gone, before it updated the secrets indexes, cannot be
run again: there is no source left. Its message then names the commands that finish it: `mintmark index`
with the folder of each index the move would have updated or created (left out when there is none), then
`mintmark verify`. If the message was lost, `move` run again exits 2, says the source does not exist or
holds no SOPS-encrypted file, and names `mintmark index` (when the repository has an index) and
`mintmark verify`.
