# Research: Operator-signed policy, seals, approvals and the operator commands

Phase 0 of the plan. Each entry records a decision, why, and what else was weighed. Facts marked
**measured** were checked on 2026-12-13 with `sops` 3.13.3, OpenSSH 9.6p1, age 1.4.0 (release
binaries and the Go library) and `golang.org/x/crypto` v0.61.0, the versions milestone 2 pinned.
Milestone 2's research (`specs/001-receipt-verify-ci/research.md`, R1 to R13) still holds; entries
here add to it and say where they change it.

## R1. Signing: `ssh-keygen -Y sign` on standard input, key named, never opened (measured)

- **Decision**: Every signature this milestone makes runs
  `ssh-keygen -Y sign -f <key> -n <namespace>` with the signed bytes on **standard input** and the
  armored signature read from standard output. `<key>` is `--key` or `MINTMARK_OPERATOR_KEY`,
  passed through as an argument; Mintmark never opens it. `ssh-keygen` reads a passphrase or asks
  for a security-key touch on the terminal itself, so its standard error is passed through to the
  operator's terminal.
- **Measured**: signing from standard input works and prints `Signing data on standard input` on
  standard error; the result verifies with `ssh-keygen -Y verify`. With `-f` naming a **public**
  key file, `ssh-keygen` signs with the matching key in `ssh-agent`, so an operator whose key
  lives only in an agent or on a security key passes its `.pub` path.
- **Why standard input**: no temporary copy of a seal or approval body on disk, and no `.sig`
  file to clean up. For the policy and `.sops.yaml`, whose signature is a sidecar file anyway, the
  same path is used so there is one signing function, in one package (`internal/sign`).
- **Alternatives**: signing a temporary file (rejected: more moving parts, same result); an
  in-process signer via `ssh-agent`'s protocol (rejected: it would put key handling, even
  indirect, into Mintmark's code, against invariant 2).

## R2. Security-key signatures: verified in process, user presence required (measured)

- **Decision**: Extend `internal/sshsig` to accept operator signatures by
  `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` keys, besides
  `ssh-ed25519` (F39). Receipts keep accepting `ssh-ed25519` only (their contract allows adding
  types later, never removing). Each signature format declares which key types it accepts.
- **Measured** (source of `x/crypto/ssh` v0.61.0, `skEd25519PublicKey.Verify` and the ECDSA
  equivalent): verification already refuses a signature whose flags lack user presence
  (`errSKMissingUserPresence`) unless the key carries `no-touch-required`, which only a
  certificate extension can set. v1 uses no certificates (milestone 2, R5), so a signature made
  without a touch is always refused, as the spec's edge case requires.
- **Measured while building (OpenSSH 9.6p1)**: `ssh-keygen -Y verify` does **not** check the
  user-presence flag; it reports "Good signature" for a security-key signature made without a
  touch. So Mintmark is stricter than the F16 hand check here, never looser: the hand check
  confirms who signed and what, and only Mintmark also confirms the touch. The tests check both
  facts (ssh-keygen accepts the untouched signature, so it is otherwise valid; Mintmark refuses
  it), and the README's hand-check section says the flag is not checked by `ssh-keygen`.
- **Testing without a device**: a test-only helper in `internal/testkit` builds security-key
  public keys and signatures in the exact wire format OpenSSH writes (application `ssh:`, flags,
  counter, the device's signature over the application and message digests), from a throwaway
  Ed25519 or P-256 key generated in the test. Every such signature is also checked with
  `ssh-keygen -Y verify`, which needs no device to verify, so the helper cannot drift from what
  OpenSSH accepts. Only `internal/testkit` may hold that code; the architecture test already keeps
  private-key operations out of product code.

## R3. Operator signer files: one format, three places

- **Decision**: The minter's data directory (`<data-dir>/operator_signers`), a deploy host's pinned
  `/etc/mintmark/operator_signers` and the repository's `.mintmark/operator_signers` all use the
  `allowed_signers` subset milestone 2 parses (R5 there), read by the same parser. An entry written
  by Mintmark is

  ```text
  operator namespaces="mintmark-policy/v1,mintmark-sops/v1,mintmark-seal/v1,mintmark-accept/v1" sk-ssh-ed25519@openssh.com AAAA… operator-workstation
  ```

  The principal defaults to `operator` (`--name` to change it, same pattern as minter names), so
  the principal is the operator's name. *Revised at the Phase 2 review (F85):* seals and approvals
  carry it (`sealed_by`, `accepted_by`) and the verifier checks it against the entry, so their hand
  check is `ssh-keygen -Y verify -I <name>`; the policy and `.sops.yaml` carry none, and their hand
  check finds it with `ssh-keygen -Y find-principals`.
- **Fingerprints** are OpenSSH's `SHA256:<unpadded base64>`, exactly as `ssh-keygen -l` prints
  them, so the operator can compare by eye.
- **Separation of kinds** (invariant 7): verify refuses to run when one key appears in both the
  minter signers and the operator signers in use (FR-015). An operator entry's `namespaces` keeps
  `ssh-keygen` from accepting an operator key for `mintmark/v1` in a hand check too.
- **Writing**: `operator-key add/remove` and `trust add-operator` rewrite the file atomically
  (temporary file in the same directory, `fsync`, rename), keep every other line byte for byte,
  and refuse a file the parser rejects rather than repairing it (N3).
- **Refusing private keys** (FR-008): input that starts `-----BEGIN` or contains
  `PRIVATE KEY`, or is not exactly one public-key line, is refused with a message that names the
  problem and never echoes the input.

## R4. The policy grammar: YAML, decoded strictly through the node tree

- **Decision**: Parse `policy.yaml` with `go.yaml.in/yaml/v3` (already a direct dependency) into a
  `yaml.Node` tree and walk it by hand against the contract
  ([contracts/policy-format.md](contracts/policy-format.md)), rather than decoding into structs.
- **Why**: struct decoding with `KnownFields` still accepts anchors, aliases, merge keys, explicit
  tags and YAML 1.1 spellings that change meaning silently; walking nodes lets every one of them
  fail with a message naming the line (N3). `yaml.v3` already refuses duplicate mapping keys.
- **Bounds**: 1 MiB, UTF-8, LF only, one document. Recipient strings up to 4 KiB (F29).

## R5. Policy checks: one package, called by `policy check`, `sign`, `rekey`, `verify` and later the minter

- **Decision**: `internal/policy` holds the grammar and one function that applies every check of
  FR-003 to a parsed policy and a loaded `.sops.yaml` (`internal/sopsrules`), returning errors and
  warnings, each naming the host. Milestone 4's minter will call it on every load (F62).
- **Each host's recipients**: inline hosts use their list; `sops_config` hosts use the rule
  `.sops.yaml` gives a **sample path**: the path template with `{host}` filled in and `{service}`
  and `{name}` replaced by fixed sample values that satisfy their patterns (`sample`,
  `SAMPLE_NAME`). An inline host must get exactly its own list from that sample path too (F28).
- **Unused rules**: a `.sops.yaml` rule whose `path_regex` matches no host's sample path is
  reported as a warning (spec edge case), never an error: rules for hand-written files outside the
  template are legitimate.

## R6. Seals and approvals: the receipt's layout, their own grammars

- **Decision**: Both use the receipt's three-part layout (manifest, empty line, armored
  signature over the manifest bytes), with their own version lines, fields and namespaces
  ([contracts/seal-format.md](contracts/seal-format.md),
  [contracts/approval-format.md](contracts/approval-format.md)). One shared helper splits and
  checks the layout; each format has its own field table, as receipts do.
- **Why**: one layout means one hand check (`sed`, `ssh-keygen -Y verify`), already documented for
  receipts, and one place where layout bugs could live.
- **Validity times** (FR-018): a seal is checked at its `sealed_at` and an approval at its
  `accepted_at`, as receipts are at `minted_at` (milestone 2, R5); the policy and `.sops.yaml`
  signatures at the current time.

## R7. Hand-written dotenv files carry encrypted comments (measured)

- **Measured**: `sops edit` on a dotenv file writes comment lines as `#ENC[AES256_GCM,…]` (the
  comment is encrypted) and drops empty lines. `sops updatekeys` leaves those lines untouched.
- **Decision** (the question milestone 2's R3 left to this milestone): in a **sealed** dotenv file,
  a line that is exactly `#` followed by a well-formed `ENC[...]` value is accepted as an
  encrypted comment and is part of the content hash (it is not a recipient line). A `#` line with
  anything else (a plaintext comment) fails strict parsing, and a **minted** file still accepts no
  comment line at all. Empty lines still fail everywhere. Names in sealed files follow
  `^[A-Za-z_][A-Za-z0-9_]{0,127}$` (environment-variable names), not the minted-name rule.

## R8. Non-dotenv SOPS files: metadata read through SOPS's own stores

- **Decision**: For YAML, JSON, INI and binary (stored as JSON) secret files, read the SOPS
  metadata with SOPS's own store for that format (`stores/yaml`, `stores/json`, `stores/ini`),
  which parses the encrypted file **without decrypting**. From it take the age recipients; refuse
  any other key type, key groups, Shamir settings and partial-encryption settings as for dotenv
  (milestone 2, R3). The content hash of these files is the SHA-256 of the whole file (F72).
- **Measured**: each format keeps the age recipients in its metadata (`sops.age[].recipient` in
  YAML and JSON, `age__list_N__map_recipient` in INI); `sops updatekeys` rewrites only those
  entries and `lastmodified` is unchanged.
- **Format choice**: by extension, as `sops` itself does (`.yaml`/`.yml`, `.json`, `.ini`,
  anything else is binary), after milestone 2's content detection (R9 there) has said it is a
  SOPS file. A file whose content says one format and whose name another fails.
- **Alternatives**: our own parsers for three more formats (rejected: SOPS's stores are exactly
  what `sops` will read, already in the module graph, and need no key).

## R9. Running `sops`: terminal for `edit`, captured for `updatekeys` (measured)

- **Measured**: `sops edit` on a path that does not exist creates the file from what the editor
  writes, encrypted to the `.sops.yaml` rule for the path. When the editor changes nothing it
  prints `File has not changed, exiting.` and **exits 200**, leaving the file byte-identical. When
  the edited text does not parse, it prints the offending line **in plaintext** in its error and
  waits for Enter to reopen the editor; with no terminal on standard input it repeats forever.
  It does not create a missing parent directory (measured while building: "Could not open
  in-place file for writing"), so `mintmark edit` creates it first. An encrypted comment is
  written as `#ENC[AES256_GCM,…,type:comment]`.
- **Decision for `edit`**: run `sops edit --input-type <t> --output-type <t>` with standard
  input, output and error connected straight to the operator's terminal, as if they had typed the
  command; Mintmark captures none of it, so nothing `sops` shows can reach a Mintmark log or
  output (N2). `mintmark edit` refuses to run unless standard input is a terminal. Exit 200 is
  "unchanged": the seal is left alone (F77 step 3).
- **Decision for `updatekeys`**: run `sops updatekeys -y --input-type <t> <file>` with output
  captured; it prints only paths and status, never values. A failure reports the file and
  `sops`'s exit status.
- **Environment**: passed through unchanged (`os/exec` default), so `sops` finds
  `SOPS_AGE_KEY_FILE` or its default key location itself. Mintmark names none of `sops`'s key
  variables (the architecture test checks this).
- **Tests** run `edit` under a pseudo-terminal made with `script -qec` (util-linux, present on CI
  runners), with `EDITOR` set to a script that writes a known fake value.

## R10. Safe to run again: how `rekey` and `move` resume

Re-keying a sealed non-dotenv file changes its whole-file hash, so its seal must be made again
after `sops updatekeys`. A run interrupted between the two leaves a file whose seal no longer
matches: exactly what a tampered file looks like. A second run must finish the job without ever
sealing a file it cannot show is the same content re-keyed.

- **Decision**: before re-keying such a file, `rekey` and `move` save a copy of its ciphertext in a
  pending directory outside the repository (`$XDG_STATE_HOME/mintmark/pending/<hash of the
  repository's absolute path>/`, mode 0700). After sealing, the copy is removed. On a later run, a
  sealed non-dotenv file whose seal does not match is re-sealed **only if** a pending copy exists
  whose whole-file hash equals the seal's `content_sha256`, and the current file equals that copy
  in every part except the age recipients, compared through SOPS's store (R8): same data, same
  encrypted values, same MAC, same other metadata. Otherwise the command stops, names the file,
  and says to inspect it and seal it by hand (`mintmark seal`) if it is right.
- **Copies are ciphertext**, so keeping one outside the repository discloses nothing the
  repository does not.
- **Dotenv files** need none of this: their seal and receipt survive a re-key (F65).
- **`move` order**: copy to the destination, re-key there, re-seal if needed, then remove the
  source. A second run finds both, recognises the destination as the source re-keyed (dotenv:
  same content hash; other formats: as above, against the source itself) and finishes by removing
  the source.
- **`rekey` targets** are recomputed on every run from the files themselves: a file whose
  recipients differ from `.sops.yaml`'s rule. No state is needed for those.

## R11. Which hosts a file belongs to, without the policy

- **Decision**: unchanged from milestone 2: files with the same recipient set belong to the same
  host (F14). `seal`, `edit` and `move` use this for check 9 (no name twice on a host). `rekey`
  reports "per host" using the policy's hosts and their sample paths (R5); a file under no host's
  rule is reported by path.

## R12. Approvals in CI

- **Decision**: with `--base`, when rotation protection finds a forbidden secret given new
  content, it looks for `<new file>.accept`. The change passes when that approval parses, is signed
  under `mintmark-accept/v1` by an operator key **from the base**, and its `minted_for`, `name`,
  `from_sha256` (the base's content hash) and `to_sha256` (the change's) match. Any mismatch fails,
  naming the field.
- **Inert approvals** (FR-021): every `.accept` in the repository must have its secret file, parse
  and carry a valid signature by a trusted operator key, at its `accepted_at`; one that matches no
  change is ignored. An approval for a rollback, or for a sealed file (`path`), is checked the same
  way and never needed by CI: the host ledger (milestone 6) uses it.
- **Summary**: an approved change is listed first, with the approval's reason, and a new JSON
  field carries it (allowed within `mintmark-verify/v1`).

## R13. Never opening a private key: how the tests show it

- **Static** (extends milestone 2's architecture test): no product package names an age key
  variable (`SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE`, `SOPS_AGE_KEY_CMD`, `SOPS_AGE_SSH_PRIVATE_KEY_FILE`)
  or a private-key parsing API; `MINTMARK_OPERATOR_KEY` is read only in `internal/sign`, which
  passes it to `ssh-keygen` as an argument; only `internal/sign` and `internal/sopsrun` start
  `ssh-keygen -Y sign` and `sops`.
- **At run time**: the operator commands' tests load the throwaway operator key into an
  `ssh-agent`, pass the **public** key file as `--key`, and watch the private key file with
  inotify: no process may open it during the run. The age key reaches `sops` through
  `SOPS_AGE_KEY_FILE`; combined with the static check, no Mintmark code can name it.
- **Rejected**: tracing system calls (`strace`): not installed on CI runners and fragile across
  Go's threads; a test that only checks one of the two kinds of key.

## R14. The local test kit's tools

- **Decision**: `scripts/install-tools.sh` gains `age` 1.4.0 (`age-keygen` makes post-quantum keys
  by default from 1.4.0), downloaded from the GitHub release and checked against pinned SHA-256
  sums. The script also uses `ssh-keygen`, `sops`, `git` and the built `mintmark`, and runs on
  Linux (macOS should work, untested, as for the rest).
- **Measured**: the release archives' SHA-256 sums are
  `63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd` (linux-amd64) and
  `2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436` (linux-arm64);
  `age-keygen` from the amd64 archive reports `v1.4.0` and writes an `age1pq1…` recipient. Age
  publishes Sigsum proofs, not a checksum file, so `scripts/update-tool-sums.sh` cannot fetch the
  sums: a version change is pinned by hand after checking the proof, and Renovate's pull request
  fails on the checksum until then, as for `sops`.
- **Not in CI's path for tests**: the Go tests keep making age keys with the age library
  (milestone 2, R11). The test kit's own test runs the script, which needs `age-keygen`, so CI
  installs it.

## R15. Confirmation and `--yes`

- **Decision**: a command that signs, re-keys or moves shows its plan, then asks on the terminal
  (`Proceed? [y/N]`); anything but `y` or `yes` changes nothing and exits 1. Without a terminal and
  without `--yes`, it refuses before changing anything, so a script can never hang on a prompt.
  `--dry-run` shows the plan and exits 0 without asking. The prompt tests run under `script`
  (R9).

## R16. Exit statuses for the operator commands

- **Decision**: the same three as `verify`: 0 done (or nothing to do), 1 refused or failed (a check
  failed, the operator declined, the closing `verify` failed), 2 could not run (bad arguments, no
  repository, a tool missing, an unreadable file). A command that changed files and then failed
  its closing `verify` exits 1 and says the files were changed.

## R17. Gaps in the product spec found while planning

None needing a change. Two details are fixed here as contracts rather than product-spec text,
since the product spec leaves them to the feature spec: the hand-written name pattern (R7) and the
operator signer entry's principal (R3).
