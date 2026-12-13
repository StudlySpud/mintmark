# Research: Receipt format, `mintmark verify` and the project's CI

Phase 0 of the plan. Each entry records a decision, why, and what else was weighed. Facts marked
**measured** were checked on 2026-12-12 with `sops` 3.13.3 and `age` 1.4.0 (release binaries),
and the SOPS 3.13.3 source from the Go module proxy.

## R1. The content hash survives a re-key with the pinned `sops` (measured)

- **Decision**: Keep F65 as written. FR-004 to FR-006 define the canonical form.
- **Evidence**: A dotenv file encrypted to two post-quantum recipients, then re-keyed with
  `sops updatekeys` to one, then back to two: the hash of the non-recipient lines (the F16
  command) was identical across all three versions. A no-op `updatekeys` left the file
  byte-identical.
- **Consequence for F67**: adding a recipient rewrites **every** recipient's `__map_enc` line,
  not only the new one (`sops` re-encrypts the data key to the whole list). The rule "recipient
  lines may change only when the set of recipients changes" is therefore per file and per set:
  if the set changed, any recipient line may change.

## R2. `sops` needs `--input-type dotenv` for `.env.sops` files (measured)

- **Finding**: `sops` picks the format from the extension, so it reads `NAME.env.sops` as JSON
  (`Could not unmarshal input data: invalid character 'M'`). `sops decrypt` and
  `sops updatekeys` both need `--input-type dotenv` (and `--output-type dotenv` for decrypt).
- **Decision**: Test helpers always pass the types explicitly. The same applies to `render` and
  the operator commands in later milestones; noted here so they inherit it. The README's
  operator procedures must show the flag.

## R3. Recognised `sops_` metadata keys for SOPS 3.13.3 (from source)

- **Source**: the `mapstructure` tags of `stores.Metadata` and its key types in
  `stores/stores.go`, flattened with the `sops_` prefix by the dotenv store.
- **Decision**, three classes:
  - **Required**: `sops_version`, `sops_mac`, `sops_lastmodified`, and at least one
    `sops_age__list_<N>__map_recipient` / `__map_enc` pair.
  - **Permitted**: `sops_unencrypted_suffix` (the minter writes it, decision record 0001).
  - **Recognised but refused**, each with its own message: partial-encryption settings
    (`encrypted_suffix`, `unencrypted_regex`, `encrypted_regex`, `unencrypted_comment_regex`,
    `encrypted_comment_regex`, `mac_only_encrypted`), other key types (`pgp`, `kms`, `gcp_kms`,
    `azure_kv`, `hc_vault`, `hckms`), and `key_groups` / `shamir_threshold`.
  - Anything else starting `sops_` is **unknown** and fails (F65).
- **Guard**: a test runs the pinned `sops` to produce files for each supported shape and fails if
  it emits a `sops_` key outside these classes (FR-007). A SOPS upgrade that adds a key fails
  that test, which the N10 runbook already requires to pass.
- **Comments**: the SOPS dotenv store reads and writes `#` comment lines and skips empty lines.
  A minted file has neither, so strict parsing refuses both in this milestone. Whether sealed
  hand-written files may carry comments is milestone 3's decision.

## R4. Signature verification: in-process, public keys only, cross-checked with `ssh-keygen`

- **Decision**: Verify SSH signatures (the SSHSIG format, `PROTOCOL.sshsig`) in Go, on
  `golang.org/x/crypto/ssh` (already in the module graph through SOPS). Accept `ssh-ed25519`
  keys and the `sha512` hash only in this milestone. Security-key types (F39) arrive with operator
  keys in milestone 3; adding one is an addition, not a change.
- **Rationale**: Verification uses only public keys, so principles I and II and invariant 2 are
  untouched: they govern private keys, which stay with `ssh-keygen` for **signing**. In-process
  verification avoids two `ssh-keygen` processes per receipt (`find-principals`, then `verify`),
  which would put SC-005 (1,000 files in under 10 s) at risk, and makes failure messages precise.
- **Guard**: tests sign with the real `ssh-keygen -Y sign` and check that the verifier and
  `ssh-keygen -Y verify` agree, on every valid and tampered case. This is also what F16 promises
  readers: the hand check gives the same answer.
- **Alternatives**: `ssh-keygen -Y verify` for every receipt (rejected: speed above, and
  `allowed_signers` validity times are evaluated at the current time unless passed
  separately); a third-party SSHSIG library (rejected: about 150 lines of well-specified format
  do not justify a dependency, N10, constitution V).

## R5. `allowed_signers`: a strict subset of OpenSSH's format

- **Decision**: Parse OpenSSH's `allowed_signers` format (`ssh-keygen(1)`, ALLOWED SIGNERS):
  blank and `#` lines allowed; each entry is principals, optional options, key type, base64 key,
  optional comment. Options supported: `namespaces="..."` (if present, must include the namespace
  being checked), `valid-after="..."`, `valid-before="..."`. Values are in double quotes, as
  OpenSSH requires (found by the cross-check with `ssh-keygen`). Times must end in `Z`: OpenSSH
  reads a time without it in the machine's local zone, so a verdict would depend on where it ran.
  Validity bounds are inclusive, as in OpenSSH. `cert-authority` and any other option fail
  with a "could not run" error naming the line: v1 uses no certificates.
- **Validity times** are evaluated at the receipt's signed `minted_at`, not at the current time.
  This is what F34 relies on: a retired key marked `valid-before` keeps old receipts verifying
  and stops new ones. The README must say that a key suspected **stolen** is removed, not only
  marked, because its holder can sign any `minted_at`.
- **Principals are minter names** (F84, added to the product spec while planning): the
  receipt's signed `minted_by` must be one of the principals of the entry whose key verified the
  signature. This is exactly what `ssh-keygen -Y verify -I <minted_by>` checks, so the hand check
  needs no separate `find-principals` step. Principal lists are comma-separated; wildcard
  patterns (`*`, `?`, `!`) are refused in this file, since a pattern would let one entry vouch for
  any name.

## R6. Matching `.sops.yaml` rules: SOPS's own code

- **Decision**: Use `config.LoadCreationRuleForFile` (F28, decision record 0001), with the path
  relative to the repository root. For `--base`, the base ref's `.sops.yaml` bytes are written to a
  private temporary directory (mode 0700) and loaded from there, since the function takes a path.
- **Measured behaviour** (source): rules are tried in order, the first whose `path_regex` matches
  the relative path wins, and a rule with no `path_regex` matches everything. No matching rule
  fails check 4 naming the path.
- **Caveat recorded**: `config` imports the root `sops` package, which imports `audit`, whose
  `init()` reads `/etc/sops/audit.yaml` before any Mintmark code runs (decision record 0001).
  This applies to every command of the one binary. Section 6.3's startup check (milestone 4)
  covers the minter; for `verify`, CI runners and deploy hosts have no such file. No action in
  this milestone beyond noting it in the README's requirements.

## R7. Classifying age recipients

- **Decision**: Parse each recipient with SOPS's own age package (F29), then classify by its
  Bech32 human-readable part: `age1pq` is post-quantum hybrid, `age` is classic X25519, and
  anything else (a plugin recipient such as `age1yubikey…`) is refused (F29). Since every
  recipient in a secret file is checked while it is parsed, such a file fails `parse` (check 5),
  which runs before `recipients` (check 4). A string that
  does not parse fails. No length limit below 4 KiB on a recipient (F29: about 1,960
  characters).

## R8. Reading the base ref: the `git` command line

- **Decision**: Run `git` as a subprocess (no shell): `rev-parse --verify --end-of-options
  <ref>^{commit}` to resolve the ref once, `ls-tree -r -z <commit>` to list files, and one
  `cat-file --batch` process to read blobs. For F82, `log -1 --format=%H <commit> --
  .sops.yaml` finds the last change to `.sops.yaml`, and its parent's copy is the "previous" one.
- **Rationale**: CI runners always have `git`; a Git library (go-git) would add a large dependency
  for three read-only operations (constitution V). Rename detection is **not** used: the
  verifier identifies secrets by `minted_for` and `name` (F14 check 7), so Git's heuristics
  cannot be fooled into hiding a change.
- **Safety**: arguments never pass through a shell; the ref is resolved to a commit ID before
  use; `git` runs with `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0` and
  `-c core.fsmonitor=false`. None of these commands runs hooks.
- **Shallow clones**: a missing base commit is a "could not run" error whose message says to
  fetch the base branch (`fetch-depth: 0` in the integration example).

## R9. Which files are secret files

- **Which files**: the files Git would commit (F14): `git ls-files -z --cached --others
  --exclude-standard --deduplicate`, run in the repository root, read from the working tree. Ignored
  files are not part of the repository, so a host's rendered `.env` (section 8, item 4), a
  developer's local `.env`, build output and dependencies are never read; a file force-added
  with `git add -f` is tracked, so it is. A listed path missing from the working tree (deleted
  but not yet staged) is skipped, and so is a submodule. Outside a Git checkout `verify` cannot
  run (exit 2).
- **Rejected**: walking the directory (the first implementation), which made every host fail
  after its first `render` and every developer with a local `.env` fail before committing; and
  skipping only ignored `.env` files, a special case where the rule above is general.
- **Decision**: Never follow symlinks. A regular file is
  a **SOPS file** if it contains `ENC[AES256_GCM,` and one of the SOPS metadata markers for a
  format SOPS writes: a line starting `sops_mac=` (dotenv), a line `sops:` (YAML), the key
  `"sops"` (JSON and binary), or a line `[sops]` (INI). It is a **dotenv secret file** if its name is
  `.env.sops` or ends `.env.sops`.
- **Rationale**: F14 recognises secret files by content, not name, so a requester cannot hide one
  under an unexpected name. Erring towards "is a SOPS file" fails safe: the cost of a false match
  is a clear error, never a missed file.
- **Symlinks**: a symlink whose name ends `.sops`, `.mint`, `.seal` or `.accept`, or is named
  `.env`, `.sops.yaml` or sits under `.mintmark/`, fails: the verifier and `render` must see
  the bytes Git stores.
- **Path arguments** narrow checks 1 to 6 and 10. Checks 7 and 9, the summary and the `.env`
  check always consider the whole repository, so a file cannot escape rotation protection by
  sitting outside the paths given. A secret file and its receipt are one unit: naming either
  brings both into scope, so naming a single file checks it against its receipt. (Found while
  building User Story 4: naming only `X.env.sops` used to leave `X.env.sops.mint` out of scope,
  and the file was then checked against nothing.)

## R10. Bounds (N3)

- **Decision**: secret file at most 1 MiB; receipt at most 8 KiB; `allowed_signers` and
  `.sops.yaml` at most 1 MiB each; a line in a secret file at most 64 KiB; at most 64 recipients
  per file. Anything over a bound fails with the bound named. A post-quantum file with three
  recipients is about 14 KB (section 12), so these leave a wide margin.
- **Large files**: every file is read up to the bound plus one byte, and a longer one also from
  its last 1 MiB. SOPS writes its metadata at the end of a file, so a large SOPS file is still
  recognised, and fails, whatever its name; a large file is never read whole (code review, T056).

## R11. Versions to pin

- **Go**: 1.27.5 (latest 1.27 patch on the Go module proxy), in `go.mod`'s `toolchain` line
  and CI. `go.mod`'s `go` line is 1.26.0: SOPS 3.13.3 needs 1.25.8, but every `golang.org/x/crypto`
  release with the fixes for GO-2026-5932, GO-2026-6354 and GO-2026-6355 (v0.56.0 and later) needs 1.26.0.
- **SOPS**: Go module and command line both at 3.13.3 (decision record 0001), grouped in Renovate.
- **age**: no command line. Tests make age keys with the `filippo.io/age` Go library, already
  in the module graph through SOPS and verified by Go's checksum database; required at v1.4.0
  (decision record 0001). The release binaries were checked against age's Sigsum proofs on
  2026-12-12 before this decision, and are no longer used.
- **govulncheck**: `golang.org/x/vuln` v1.11.0.
- **OpenSSH**: the runner's `ssh-keygen` (Ubuntu 24.04 ships 9.6, which has `-Y`). Not pinned:
  it is the operating system's tool, as on deploy hosts.
- Release binaries are downloaded in CI from GitHub releases and checked against pinned SHA-256
  sums, which Renovate updates with the version.

## R12. Test approach

- **Decision**: Tests build every repository they need at run time, in temporary directories:
  the `filippo.io/age` library for age keys (`GenerateHybridIdentity`, `GenerateX25519Identity`),
  `ssh-keygen` for a throwaway signing key and for signing receipts, the pinned `sops` to encrypt
  and re-key, and `git` for base/change pairs. No key, encrypted file or receipt is committed.
  Only `internal/testkit` touches a private key, to write a throwaway age identity to a temp file
  for `sops`; it never parses an SSH private key. The architecture test keeps every other package,
  and all product code, free of private-key generation and parsing.
- **Traceability**: test names carry the requirement they cover
  (`TestVerify_F46_ForbiddenRotationUnderNewPath`), per FR-020.
- **Architecture test**: a test fails if any non-test package under `internal/` or `cmd/` names an
  identifier for parsing private keys (age identity parsing, `ssh.ParsePrivateKey`,
  `ssh.ParseRawPrivateKey`) or the `SOPS_AGE_KEY` variables. This makes invariant 2 a failing
  test rather than a rule to remember (constitution IV).
- **No value leaks**: `verify` never decrypts, but a test still plants a known fake value in every
  test file's plaintext and asserts it never appears in `verify`'s output, human or JSON, on
  every path. Cheap now, and the harness is reused by `render` in milestone 6.

## R13. Gaps in the product spec found while planning

The receipt grammar is permanent once receipts exist, and two of its fields had no pattern in
the product spec, and a reviewer could not tell which minter made a receipt. All were fixed in
the product spec with this plan (constitution VI):

- **Minter names** (F84): a new signed field `minted_by`, the minter's name from
  `mintmark.yaml`, checked against the principal of the verifying key in `allowed_signers`.
  Same pattern as host names.

- **Host names** (`minted_for`, and hosts in the policy): `^[a-z0-9][a-z0-9.-]{0,62}$`.
- **Token names** (`requester`): `^[a-z0-9][a-z0-9-]{0,62}$`, the same as service names.
- **What `requester` records**: F20 said the token's id appears in receipts, while F11's example
  shows the token's name. Decided with the operator: the **name** only, as in F11, and token names
  become unique among every token ever created, so a name always means one credential. The
  receipt's `request_id` leads to the token's id through the audit log. F20 was corrected.

The comment rule ("printable characters only") is made exact in the receipt contract: Unicode
graphic characters and the ASCII space, excluding format characters (category Cf, such as
bidirectional overrides, which can make text read differently from what it says), with no
leading or trailing space. The minter (milestone 4) applies the same rule to requests.
