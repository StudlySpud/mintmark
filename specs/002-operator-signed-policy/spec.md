# Feature Specification: Operator-signed policy, seals, approvals and the operator commands

**Feature Branch**: `claude/gallant-allen-umsls0`

**Created**: 2026-12-13

**Status**: Draft

**Input**: Milestone 3 of the product spec (`docs/product-spec.md`, section 14). The policy format
(4.8, F38), signing and checking it (`mintmark policy check`, F39, F62), signed `.sops.yaml`
(F42, F43), `allow_classic_recipients` (F66), operator recipients (F68), separate hosts (F74),
and the operator-key commands (F40), accepting security-key operator keys (F39). Seals (F72,
F76: `mintmark seal`, `seal --all`, `trust add-operator` and the verifier's seal check),
`mintmark sign` (F75), the operator commands `edit`, `rekey` and `move` (F77 to F79, section
4.15), approvals (F83: `mintmark accept` and the verifier's approval check in CI), and the
operator key lifecycle (F70, `verify --signed-by`). No server yet: the commands work on a data
directory and a test repository. Brings the local test kit (`examples/local/`) and the first
runbooks of the operator guide (F80).

**How to read this spec.** The product spec is the source of truth. This spec selects which of
its requirements milestone 3 delivers, fixes the details the product spec leaves to it, and says
how each is shown to work. Where it names a requirement (F14, N12, ...), the product spec's text
applies unchanged and is not repeated here. Milestone 2's feature spec
(`specs/001-receipt-verify-ci/spec.md`) and the as-built reference (`docs/reference/`) describe
the verifier this milestone extends; what they fix stays fixed unless a requirement below says
otherwise.

## Clarifications

### Session 2026-12-13

- Q: Where does `policy.yaml` live for the commands on the operator's workstation? → A: In the
  integrating repository at `.mintmark/policy.yaml` by default, with `--policy` or
  `MINTMARK_POLICY` for a policy kept elsewhere; every command prints the path it used. It is a
  trust file that CI checks (check 8), and F59's exception accepts a change to it signed by an
  operator key from the base, as for `.sops.yaml`. The product spec was changed first (F38, F14
  check 8, F59, sections 3.4, 6.1, 7.4, 8, 8.1, 17).
- Q: With no operator signers file, does `verify` refuse to run or skip the operator checks? → A:
  It runs, says that check 8 was skipped, and fails every seal and approval, as F58 already
  provides for a host with no pinned operator key. The first-setup runbook gives the bootstrap
  order, since nothing older can vouch for the first operator key: the trust files alone in one
  deliberately merged change, then the seals, then `verify --base` as a required check.
- Q: When a re-key also changes the policy (an inline host's new key), does `rekey` sign the
  policy too? → A: Yes: it signs `.sops.yaml`, and the policy when its content no longer matches
  its signature, both shown in the plan before confirmation (product spec F78 updated).
- Q: Does the test kit make minted files before the minter exists, so every runbook can be
  walked now? → A: No. It makes only what the operator would make (keys, signed policy and
  `.sops.yaml`, sealed hand-written files). The runbooks for moving a service and approving a
  forbidden change are written now, covered by automated tests with the Go test helpers, and
  walked by hand in milestone 4, when the kit gains the minter.
- Q: Does `verify` read `MINTMARK_POLICY`? → A: No. `verify` reads `--policy` or the default
  `.mintmark/policy.yaml` only, so its verdict never depends on a CI runner's or host's
  environment; the workstation commands (`policy check`, `sign`, `rekey`, `move`) read it. The
  README and runbooks explain both arrangements (policy in the repository, or kept elsewhere).
  Product spec F38 changed first.
- Q: Do operator signatures name the operator, as receipts name their minter (F84)? → A: Yes.
  Seals carry `sealed_by` and approvals `accepted_by`: the principal of the signing key's entry
  in the operator signers, required to match it when verified. The policy and `.sops.yaml`,
  signed whole in a `.sig`, carry no name; the commands print the signing entry's name and
  fingerprint. Asked at the Phase 2 review, before any seal or approval existed. Product spec
  F85 added first.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The operator checks and signs the policy and `.sops.yaml` (Priority: P1)

The operator writes `.mintmark/policy.yaml` and `.sops.yaml` in the repository, runs `mintmark
policy check` and fixes what it reports, then runs `mintmark sign`, touching their security key once
per file. A policy that would put two hosts on identical recipients, use a classic recipient without
`allow_classic_recipients`, or leave a host without an operator recipient is reported before
anything is signed. The operator's public key is trusted with `mintmark operator-key add` on a data
directory, ready for the minter that arrives in milestone 4.

**Why this priority**: Every other part of the milestone, and every later milestone, depends on
the policy format, the operator key and the signatures. The minter in milestone 4 runs the same
checks on every load (F62), so they are fixed here first.

**Independent Test**: With throwaway age keys and a throwaway operator SSH key, write policies
and `.sops.yaml` files for the example hosts, run `policy check` on each good and bad case, sign
the good ones with `mintmark sign`, and check each signature with `ssh-keygen -Y verify`. No
server, no network.

**Acceptance Scenarios**:

1. **Given** a valid policy at `.mintmark/policy.yaml` for `app-host-01`, `app-host-02` (both
   `sops_config`) and `lab-host` (inline recipients) and a matching `.sops.yaml`, **When**
   `mintmark policy check` runs with no arguments, **Then** it passes, prints the policy path it
   used, and names each host with its recipient source and recipient count (F38, F62).
1a. **Given** the same policy kept outside the repository, **When** `policy check` runs with
   `--policy <file>` or `MINTMARK_POLICY`, **Then** it checks that file and prints its path
   (F38).
2. **Given** a policy with an unknown, duplicated or mistyped field, **When** `policy check` runs,
   **Then** it fails naming the field; nothing is guessed or repaired (N3, F38).
3. **Given** a host whose recipients include a classic X25519 key, **When** `policy check` runs
   with `allow_classic_recipients` off, **Then** it fails naming the host and the key; with it
   on, it passes (F66).
4. **Given** a host whose recipients include none of the `operator_recipients`, **When** `policy
   check` runs, **Then** under `operator_recipient_check: error` it fails naming the host, and
   under `warn` it passes with a warning naming the host (F68).
5. **Given** two hosts with identical recipients, **When** `policy check` runs, **Then** it fails
   naming both; **given** two hosts sharing a recipient other than an operator recipient,
   **Then** it passes with a warning naming the hosts and the recipient (F74).
6. **Given** an inline host whose recipients differ from what `.sops.yaml` assigns to its paths,
   or a `sops_config` host whose paths match no `.sops.yaml` rule, **When** `policy check` runs,
   **Then** it fails naming the host (F28).
7. **Given** a policy that passes, **When** `mintmark sign --key <operator key>
   .mintmark/policy.yaml .sops.yaml` runs, **Then** it writes `policy.yaml.sig` under
   `mintmark-policy/v1` and `.sops.yaml.sig` under `mintmark-sops/v1`, each of which `ssh-keygen -Y
   verify` accepts with that namespace and no other (F39, F42, F75).
8. **Given** a policy that fails `policy check`, **When** `mintmark sign` runs, **Then** it signs
   nothing, leaves every existing signature as it was, and reports the check's failure (F75).
9. **Given** a signed policy and `.sops.yaml`, and the operator's public key trusted in a data
   directory, **When** `policy check` runs with that trust, **Then** it reports both signatures
   valid; **given** either file edited after signing, signed by an untrusted key, or signed
   under the wrong namespace, **Then** it fails naming the file (F41, F42, N12).
10. **Given** operator keys of types `ssh-ed25519`, `sk-ssh-ed25519@openssh.com` and
    `sk-ecdsa-sha2-nistp256@openssh.com`, **When** each signs a policy, **Then** `policy check`
    and `mintmark verify` accept the signatures (F39, N12).
11. **Given** a data directory, **When** the operator runs `mintmark operator-key add`, `list`
    and `remove`, **Then** keys are added, listed with their fingerprints, and removed by
    fingerprint; a private key, a malformed line or an unsupported key type is refused without
    being echoed (F40).

---

### User Story 2 - A hand-written secret file is sealed, and an unsealed one is refused (Priority: P1)

The operator edits a vendor token into a host's hand-written `.env.sops` and seals it with
`mintmark seal`. CI and later the deploy host accept the file because the seal is signed by an
operator key. A file a requester encrypted itself, a sealed file changed afterwards, or a seal
signed by the minter's key or an unknown key fails. Adopting Mintmark on a repository that
already holds hand-written files is one `mintmark seal --all`.

**Why this priority**: Without seals, every hand-written file in an integrating repository fails
`mintmark verify` today (milestone 2's check 1), so the verifier cannot be adopted on a real
repository. Seals close the same gap for hand-written files that receipts close for minted ones
(section 4.13).

**Independent Test**: In a test repository with hand-written dotenv, YAML and JSON SOPS files,
seal them, run `verify`, then tamper with files and seals and check each verdict.

**Acceptance Scenarios**:

1. **Given** a hand-written `.env.sops` with correct recipients and only encrypted values,
   **When** the operator runs `mintmark seal` on it, **Then** a `<file>.seal` is written in the
   F72 format, signed under `mintmark-seal/v1`, with the file's `names` and content hash, and
   `verify` passes it (F72, F14 checks 1, 2, 3 and 6).
2. **Given** a sealed dotenv file re-keyed with the pinned `sops`, **When** `verify` runs,
   **Then** the seal still matches (F72, F67).
3. **Given** a sealed YAML or JSON SOPS file, **When** it is re-keyed, **Then** `verify` fails on
   its content hash until it is sealed again; sealed again, it passes (F72).
4. **Given** a SOPS file of any format and name with no receipt and no seal, **When** `verify`
   runs, **Then** it fails naming the file (F14 check 1, N12).
5. **Given** a sealed file whose value, names or any non-recipient line changed after sealing,
   **When** `verify` runs, **Then** it fails on the content hash or on `names` (F14 checks 3, 6).
6. **Given** a seal signed by the minter's signing key, by a key in neither trust file, or under a
   namespace other than `mintmark-seal/v1`, **When** `verify` runs, **Then** it fails (F14 check
   2, N12).
7. **Given** a repository with hand-written files of several formats, some already sealed and
   some minted, **When** `mintmark seal --all` runs, **Then** it seals exactly the SOPS files
   that have neither a receipt nor a seal, and `verify` then passes (F76).
8. **Given** a minted file (one with a `.mint` receipt), **When** `mintmark seal` runs on it,
   **Then** it refuses, since a file has exactly one of the two (F14 check 1).
9. **Given** a hand-written file whose recipients differ from what `.sops.yaml` assigns, with an
   unencrypted value, or sharing a variable name with another secret file of its host, **When**
   `mintmark seal` runs on it, **Then** it refuses and names the problem; it never seals a file
   that `verify` would fail (F77 step 4).
10. **Given** any `seal` run, **When** its output and the files it wrote are inspected, **Then**
    no decrypted value appears, because `seal` decrypts nothing (F72, N2).

---

### User Story 3 - CI checks the operator's signatures and lets a signed re-key or policy change through (Priority: P1)

The operator adds a rebuilt host's new key to `.sops.yaml`, signs it and re-keys the host's files,
or adds a host to the policy in `.mintmark/policy.yaml` and signs it.
The pull request changes `.sops.yaml`, its signature and the re-keyed files together, and CI
passes it: the new `.sops.yaml` carries a valid signature by an operator key read from the base
branch. A change to `.sops.yaml` that is unsigned, or signed by a key the same change adds, still
fails.

**Why this priority**: Milestone 2 fails every `.sops.yaml` change under `--base`, including a
re-key's (its Assumptions). That makes the documented re-key flow (section 8, item 11) impossible
in CI until this milestone delivers F59's exception and check 8.

**Independent Test**: Build a test Git repository with a base commit and change commits for a
signed re-key, an unsigned `.sops.yaml` change, a re-key signed by a key added in the same
change, and a change to the operator signers file; run `verify --base` on each.

**Acceptance Scenarios**:

1. **Given** a repository whose operator signers file trusts the operator's key, **When**
   `verify` runs and `.sops.yaml.sig` is valid, **Then** check 8 passes; when the signature is
   missing, invalid, or by an untrusted key, **Then** it fails naming `.sops.yaml` (F14 check 8,
   F43).
2. **Given** a base and a change that edits `.sops.yaml`, replaces its signature with a valid one
   by a key in the base's operator signers file, and re-keys the affected files, **When** `verify
   --base` runs, **Then** it passes, uses the changed `.sops.yaml` for check 4, and lists the
   files as re-keyed (F59, F67).
3. **Given** the same change with `.sops.yaml` unsigned, or signed by a key that the change adds
   to the operator signers file, **When** `verify --base` runs, **Then** it fails with "trust file
   changed: needs operator review", naming `.sops.yaml` (F59).
4. **Given** any change to `.mintmark/allowed_signers` or `.mintmark/operator_signers`, **When**
   `verify --base` runs, **Then** it fails as a trust-file change, signed or not (F59).
5. **Given** a change that only re-signs `.sops.yaml` with another trusted operator key, content
   unchanged, **When** `verify --base` runs, **Then** it passes (F70, replacing a key).
5a. **Given** a change to `.mintmark/policy.yaml` adding a host, signed by a key from the base's
   operator signers file, **When** `verify --base` runs, **Then** it passes; unsigned, signed by
   a key the change adds, or failing `policy check` (for example a new host with the same
   recipients as an existing one), **Then** it fails naming the policy (F59, F62, F74).
6. **Given** a sealed file changed in a pull request with a new seal signed by an operator key
   that the same change adds to the operator signers file, **When** `verify --base` runs, **Then**
   it fails, because seals are checked against the base's operator keys (F59).

---

### User Story 4 - The operator approves one forbidden change, and only that one (Priority: P2)

A `rotation: forbidden` encryption key is suspected of having leaked. The requester mints a new
value with `--replace`, the operator runs `mintmark accept` on the file, and both go in one pull
request that CI passes, listing the approved change prominently. The same approval cannot be
used for any other change.

**Why this priority**: Without it, the only way to change a forbidden secret on purpose is to
override CI by hand. It depends on stories 1 and 2 (operator keys and the operator signers
file) and is used by the host in milestone 6.

**Independent Test**: Build base and change commits with a forbidden secret replaced, with and
without an approval, with an approval for other hashes, with a stale approval left from an
earlier change, and with one signed by an untrusted key; run `verify --base` on each.

**Acceptance Scenarios**:

1. **Given** a base with a forbidden secret and a change that gives it new content, **When** the
   operator runs `mintmark accept <file>` against that base, **Then** it shows the secret's
   `minted_for`, `name`, old and new content hashes and receipt times, asks for a reason and a
   confirmation, and writes `<file>.accept` in the F83 format, signed under `mintmark-accept/v1`.
2. **Given** that change with its approval, **When** `verify --base` runs, **Then** it passes and
   the summary lists the change first, as an approved change to a forbidden secret, with the
   approval's reason (F46, F83).
3. **Given** the change without an approval, or with one whose `from_sha256`, `to_sha256`,
   `minted_for` or `name` does not match the change exactly, **When** `verify --base` runs,
   **Then** it fails as rotation protection does today, and for a mismatched approval says which
   field did not match (F83, N12).
4. **Given** an approval signed by a key not in the base's operator signers file, including one
   the change itself adds, **When** `verify --base` runs, **Then** it fails (F83, F59).
5. **Given** a merged approval left in the repository, and a later change that gives the same
   secret new content again, **When** `verify --base` runs, **Then** the old approval does not let
   it through (its `from_sha256` no longer matches) and the change fails until a new approval
   replaces it (F83, N12).
6. **Given** a change that rolls a secret back to an older receipt, **When** `mintmark accept`
   runs, **Then** it writes an approval with `from` the current content and `to` the older
   content, which `verify` accepts as well-formed and validly signed; enforcing rollbacks is the
   host ledger's job in milestone 6 (F83, F73).
7. **Given** a hand-written sealed file, **When** `mintmark accept` runs on it, **Then** the
   approval names the file's `path` in place of `minted_for` and `name` (F83).

---

### User Story 5 - The operator re-keys, moves and edits with one command each (Priority: P2)

The operator rebuilds `app-host-02` with a new age key: they edit `.sops.yaml` and run `mintmark
rekey`, which checks the policy, shows what will change, signs `.sops.yaml`, re-keys exactly the
affected files, re-seals the non-dotenv ones and verifies. They move `myapp` from `app-host-01`
to `app-host-02` with `mintmark move`, and change a vendor token with `mintmark edit`. Each
command changes files only, never runs Git, and can be run again safely if interrupted.

**Why this priority**: Each task can be done by hand with `sops` and `ssh-keygen`, so these are
"should" requirements (F77 to F79), but by hand each is easy to get half right. They build on
stories 1 to 3.

**Independent Test**: In a test repository made by the test helpers (minted files need them until
the minter exists), run each command, then `verify` with and without `--base`; interrupt each
after its first file and run it again. `edit` and `rekey` are also run against the local test
kit.

**Acceptance Scenarios**:

1. **Given** `.sops.yaml` edited to replace `app-host-02`'s key, **When** `mintmark rekey` runs,
   **Then** it runs `policy check`, shows per host the recipients added and removed and the
   number of minted and sealed files affected, asks for confirmation, signs `.sops.yaml` (and the
   policy, when an inline host's keys changed it since it was last signed), runs
   `sops updatekeys` on exactly the files whose recipients differ, re-seals each affected sealed
   file that is not dotenv, runs `verify`, and ends with the reminder that the minter still
   encrypts to the old recipients until it loads the new `.sops.yaml` (F78, F82).
2. **Given** `rekey` has just run, **When** it runs again, **Then** it changes nothing and says
   so (F78, N12).
2a. **Given** `lab-host`'s new key written into both the policy's inline recipients and
   `.sops.yaml`, **When** `rekey` runs, **Then** its plan names both files, it signs both, and
   `verify` (check 8) passes the policy and `.sops.yaml` afterwards (F78, F67).
3. **Given** an edited `.sops.yaml` that fails `policy check` (two hosts identical, a classic
   key, no operator recipient), **When** `rekey` runs, **Then** it signs and re-keys nothing
   (F78 step 1).
4. **Given** a service directory on `app-host-01`, **When** `mintmark move <dir> --to app-host-02`
   runs, **Then** each file moves with its receipt, seal or approval unchanged to the path the
   path template gives, is re-keyed for the destination, and `verify --base` reports each as
   moved with its `minted_for` (F79, F69).
5. **Given** a move that would put a variable name on the destination host twice, or a
   destination host missing from `.sops.yaml` or the policy, or a hand-written `.env.sops` as the
   source, **When** `move` runs, **Then** it refuses and changes nothing (F79).
6. **Given** a hand-written file, **When** `mintmark edit` runs with an editor that changes a
   value, **Then** the file is re-encrypted by `sops edit` and sealed again, and `verify` passes;
   with an editor that changes nothing, the file and its seal are left exactly as they were
   (F77, N12).
7. **Given** a path that does not exist yet, **When** `mintmark edit` runs, **Then** it creates
   the file encrypted to the recipients `.sops.yaml` assigns and seals it (F77).
8. **Given** a minted file, **When** `mintmark edit` runs on it, **Then** it refuses and points
   to `mintmark mint --replace` (F77).
9. **Given** any of `edit`, `rekey`, `move` run with `--dry-run`, **When** it finishes, **Then**
   it has shown the plan and changed no file; **given** `--yes`, **Then** it runs without asking
   (section 4.15).
10. **Given** any of these commands interrupted after changing some files, **When** it runs
    again, **Then** it completes the work and `verify` passes (section 4.15, N12).
11. **Given** any of these commands, **When** it runs, **Then** it never opens an age key file or
    the operator's SSH private key itself, never runs Git, and no decrypted value appears in its
    output (section 4.15, invariants 2 and 3).

---

### User Story 6 - The operator adds, replaces and retires operator keys without breaking trust (Priority: P2)

The operator adds a second, offline operator key; later replaces their main key, following the
documented order (add everywhere, re-sign, check, then retire); and pins operator keys on a
deploy host with `mintmark trust add-operator`. `verify --signed-by` lists everything a key has
signed, so nothing is missed before it is retired.

**Why this priority**: The operator key is the root of every signature this milestone adds; a
key change that leaves a stale signature breaks the minter's policy load or a host's deploy
(F70). It needs stories 1 to 3 in place.

**Independent Test**: In a test repository signed by key A, add key B, re-sign with `mintmark
sign`, list with `--signed-by`, retire A with `valid-before`, and check the verdict for seals
made before and after the retirement.

**Acceptance Scenarios**:

1. **Given** a repository signed with key A, **When** `verify --signed-by <A's fingerprint>`
   runs, **Then** it lists exactly the `.sops.yaml`, policy and seals signed by A, and nothing
   else (F70, N12).
2. **Given** keys A and B both trusted, **When** the operator re-signs with `mintmark sign --key
   B` over `.sops.yaml`, the policy and every seal, **Then** `--signed-by A` lists nothing, and
   every re-signed seal keeps its body (`content_sha256`, `names`, `sealed_at`) unchanged, and
   `sealed_by` is B's name (unchanged when A and B share one) (F70, F75, F85).
3. **Given** key A marked `valid-before` a time in the operator signers file, **When** `verify`
   runs, **Then** a seal by A whose `sealed_at` is earlier is accepted and one whose `sealed_at` is
   later is refused; a `.sops.yaml` or policy signed by A is refused once the time has passed,
   since they carry no signed time (F70, N12).
4. **Given** a public key, **When** the operator runs `mintmark trust add-operator "<key>" --out
   <file>`, **Then** it shows the key's fingerprint, asks for confirmation, and adds an entry that
   `verify` uses as an operator key and never as a minter key; adding the same key again changes
   nothing (F58).
5. **Given** the same key listed in both the minter signers and the operator signers files,
   **When** `verify` runs, **Then** it stops as a setup error naming the key, because one kind of
   key never stands in for the other (invariant 7).
6. **Given** the documented replacement order followed against a data directory and a test
   repository, **When** each step completes, **Then** `policy check` with the data directory's
   keys passes at every step, so a minter would never be left without a valid policy (F70, N12).

---

### User Story 7 - A newcomer runs the whole operator side on one computer (Priority: P3)

Someone new to Mintmark runs one script from `examples/local/` and gets throwaway keys, a signed
example policy and `.sops.yaml`, and a test repository with the example hosts, sealed
hand-written files and the trust files in place. They follow the operator guide's runbooks to
seal, re-key, move and approve, and `verify` passes after each.

**Why this priority**: Section 14 requires every milestone to be testable on one workstation with
no real infrastructure, and F80 requires a runbook per operator task. It delivers no new check,
but is how the operator and later milestones exercise the real path.

**Independent Test**: Run the test kit script on a clean machine with the pinned tools, then
follow each runbook that needs no minted file in order against what it produced.

**Acceptance Scenarios**:

1. **Given** the pinned tools installed, **When** the test kit script runs, **Then** it creates in
   one directory, outside any existing repository: age keys for `app-host-01`, `app-host-02`,
   `lab-host`, the operator and an offline master key; an operator SSH key; the minter's signing key
   (for milestone 4; it signs nothing yet); a signed
   `.mintmark/policy.yaml` and `.sops.yaml`; a data directory trusting the operator key; and a Git
   repository with a sealed hand-written file per host, its `.mintmark/` trust files, and `verify`
   passing.
2. **Given** the script has run once, **When** it runs again, **Then** it refuses to overwrite
   what it made unless told to start fresh, and never touches anything outside its directory.
3. **Given** the test kit's output, **When** each runbook this milestone ships that needs no
   minted file is followed as written, **Then** every step works and `verify` passes at the end
   (F80). The runbooks for moving a service and approving a forbidden change are walked in
   milestone 4.
4. **Given** each operator command, **When** run with `--help`, **Then** it names its runbook
   (F80).

---

### Edge Cases

- A `.sops.yaml` with no signature in a repository with an operator signers file: check 8 fails.
  A repository with no operator signers file at all: `verify` says that check 8 was skipped (as
  F48 does for rotation) and fails any seal or approval, which cannot be checked; it does not
  fail a repository holding only minted files.
- A seal or approval beside no secret file, a secret file with both a `.mint` and a `.seal`, or an
  approval beside a file that has neither: fails (F14 check 1).
- A seal, approval or signature file with CR line endings: fails with the line-endings hint
  (F14 check 10, F60).
- A seal in a format version the verifier does not know, with an unknown, missing, duplicated or
  out-of-order field, or with content after the signature: fails (F61, N3). The same for
  approvals.
- A seal for a non-dotenv file that carries `names`, or a seal for a dotenv file without them:
  fails.
- A security-key signature without the user-presence flag set (made with a key created with
  `no-touch-required`): refused, because the point of the key is a touch per signature (F39).
- An operator key of a type other than the three F39 names (RSA, plain ECDSA, DSA): refused by
  `operator-key add`, `trust add-operator` and the verifier.
- `operator-key remove` of the last trusted key: allowed (revoking a compromised key must be
  possible) with a warning that a minter would then serve nothing; `remove` of an unknown
  fingerprint fails.
- A policy whose post-quantum recipient lines are about 1,960 characters long: accepted; no
  length limit shorter than that applies (F29).
- A policy naming a host that `.sops.yaml` does not cover, or a `.sops.yaml` rule covering a
  directory no policy host uses: the first fails `policy check`; the second is reported, not
  failed.
- `mintmark move` of a file with an approval beside it: the approval moves with it. Approvals are
  inert once deployed, but are never left without their file.
- `mintmark rekey` when an affected sealed non-dotenv file cannot be re-sealed (touch declined,
  security key removed): stops, reports which files are re-keyed but not yet sealed, and a second
  run completes them; `verify` fails those files until then.
- `mintmark edit` when `$EDITOR` exits with an error or `sops edit` fails: the file and seal are
  left as they were.
- `mintmark sign` given a file it does not recognise as a policy, `.sops.yaml` or seal: refuses
  rather than guessing a namespace (F75).
- `mintmark accept` when the file has not changed from the base, or the change is not to a
  forbidden secret and not a rollback: refuses, saying no approval is needed.
- A change that both adds a minter key to `allowed_signers` and changes `.sops.yaml` with a valid
  signature: fails, because `allowed_signers` changed (F59); the signed `.sops.yaml` exception
  does not extend to other trust files.

## Requirements *(mandatory)*

### Functional Requirements

**The policy (4.8, 6.2)**

- **FR-001**: The policy MUST have exactly the fields of section 6.2 and F38: `output`
  (`path_template`, `unencrypted_suffixes`), `require_service_prefix` (F64), `sops_config_file`,
  `allow_classic_recipients` (F66), `operator_recipients` and `operator_recipient_check` (F68),
  and `hosts`, each with `recipients: sops_config` or a list of age public keys (F28). The plan
  fixes the exact grammar: types, defaults, allowed characters, host-name and template rules,
  and bounds, consistent with section 5.2's request rules.
- **FR-002**: The policy MUST be parsed strictly: an unknown, duplicated or mistyped field, a
  YAML feature outside the documented grammar, or an empty host list fails, naming the field
  (N3).
- **FR-003**: One policy check MUST implement every check the minter applies on load, and
  `mintmark policy check` MUST run it without a server or any private key (F62): recipient types
  (F29), the post-quantum rule (F66), operator recipients (F68), separate hosts (F74, computed
  from each host's inline recipients or from `.sops.yaml` for a sample path under that host),
  agreement between inline recipients and `.sops.yaml` (F28), and every `sops_config` host
  matching a rule. Milestone 4's minter MUST call the same code, not a copy.
- **FR-004**: `policy check` MUST use the repository's `.sops.yaml` (or `--sops-config`), never the
  policy's `sops_config_file`, which names the path inside the minter's container. Warnings (F68
  `warn`, F74's shared recipient, a `.sops.yaml` rule no host uses) MUST be printed but not fail the
  check.
- **FR-005**: Given operator keys (`--operator-signers`, `--data-dir`, or the repository's
  `.mintmark/operator_signers` when present), `policy check`
  MUST also check `policy.yaml.sig` and `.sops.yaml.sig` and fail as F41 and F42 describe;
  without them, it MUST say that the signatures were not checked.
- **FR-006**: `policy check`, `sign`, `rekey`, `move` and `verify` MUST read the policy from
  `.mintmark/policy.yaml` at the repository root by default, or from `--policy <file>` when
  given, and MUST print the path they used (F38). The four workstation commands MUST also read
  `MINTMARK_POLICY` when `--policy` is absent; `verify` MUST NOT read it, so its verdict depends
  only on the repository and its command line. `policy check` and
  `sign` take `.sops.yaml` from the repository root likewise, overridable with `--sops-config`.

**Operator keys and signatures**

- **FR-007**: Operator keys MUST be of type `ssh-ed25519`, `sk-ssh-ed25519@openssh.com` or
  `sk-ecdsa-sha2-nistp256@openssh.com`; every other type is refused where a key is added and
  where a signature is checked (F39). A security-key signature MUST have the user-presence flag
  set.
- **FR-008**: `mintmark operator-key add`, `list` and `remove` (F40) MUST work on a data
  directory given with `--data-dir` (default `/data`, as in the container, N24), store public keys
  only, identify keys by their SSH SHA-256 fingerprint, and refuse input that is a private key,
  more than one key, or malformed, without echoing it. Milestone 4's minter reads the same store.
- **FR-009**: Every signature this milestone makes MUST be made by running `ssh-keygen -Y sign`
  with the key named by `--key` or `MINTMARK_OPERATOR_KEY`, which Mintmark passes to
  `ssh-keygen` and never opens, so a key held only by `ssh-agent` or a security key works
  (section 4.15, invariant 2). Each signed format MUST use its own namespace: `mintmark-policy/v1`,
  `mintmark-sops/v1`, `mintmark-seal/v1`, `mintmark-accept/v1` (F39, F42, F72, F83).
- **FR-010**: `mintmark sign` (F75) MUST recognise each file it is given as a policy,
  `.sops.yaml` or seal, sign it under that file's namespace, and refuse any other file. When a
  policy or `.sops.yaml` is among its inputs it MUST run `policy check` first and sign nothing if
  that fails. Re-signing a seal MUST keep its body unchanged, `sealed_at` included, except
  `sealed_by` when the new key's operator name differs, and `sign` MUST be able to re-sign every
  seal in a repository in one run (F70, F85).
- **FR-011**: `mintmark trust add-operator "<public key>" --out <file>` (F58) MUST show the key's
  fingerprint and ask for confirmation (or take `--yes`), then add an entry restricted to the
  operator namespaces, keep the file's existing entries, and change nothing when the key is
  already present. The plan fixes the entry's principal.

**Verifier: operator signers, check 8 and the re-key exception**

- **FR-012**: `verify` MUST read operator keys from `.mintmark/operator_signers` at the
  repository root by default, or from `--operator-signers <path>` (on a deploy host, the pinned
  `/etc/mintmark/operator_signers`); with `--base`, from the base ref (F43, F59). The file is a
  trust file, as milestone 2's FR-011 already provides for everything under `.mintmark/`.
- **FR-013**: When operator keys are available, `verify` MUST perform check 8 (F14): the
  signatures of `.sops.yaml` and, where the repository holds one, of `.mintmark/policy.yaml`,
  and F62's checks on that policy against the repository's `.sops.yaml` (FR-003). With
  `--base`, both signatures are checked against the base's operator keys. When they are not
  available, it MUST say that check 8 was skipped, and fail every seal and approval as having no
  trusted operator key.
- **FR-014**: With `--base`, a change to `.sops.yaml` or `.mintmark/policy.yaml` (and their
  signatures) MUST pass when each changed file carries a valid signature by a key in the base's
  operator signers file; the changed `.sops.yaml` is then used for check 4, and a changed policy
  must pass F62's checks against the `.sops.yaml` the change leaves. Any other trust-file
  change, including to `.mintmark/allowed_signers` or `.mintmark/operator_signers`, fails as
  milestone 2 provides. This replaces milestone 2's "no exception" rule (its FR-011) (F59).
- **FR-015**: `verify` MUST stop as a setup error ("could not run") when one key appears in both
  the minter signers and the operator signers file (invariant 7).

**Verifier: seals (4.13)**

- **FR-016**: The seal format MUST be exactly F72's: version line `mintmark-seal/v1`,
  `content_sha256`, `names` (dotenv files only), `sealed_by` (F85), `sealed_at`, then the
  signature block, parsed as
  strictly as milestone 2's receipts (F61, N3). The plan fixes the grammar.
- **FR-017**: `verify` MUST accept a sealed secret file in place of a minted one, performing F14
  checks 1 to 4 and 10 for every SOPS format the milestone 2 verifier recognises, and checks 5,
  6 (names) and 9 for dotenv ones; the content hash is F65's for dotenv and the whole file's
  SHA-256 otherwise (F72). Check 4 for a non-dotenv file reads its recipients from the format's
  SOPS metadata, as strictly as for dotenv.
- **FR-018**: A seal's signature MUST be checked against operator keys only, at its signed
  `sealed_at` for keys with `valid-after` or `valid-before` (F70). The policy and `.sops.yaml`
  signatures, which carry no signed time, MUST be checked at the current time.
- **FR-018a**: Seals and approvals MUST name their operator (`sealed_by`, `accepted_by`), and the
  verifier MUST require the name to be one of the principals of the operator signer entry whose
  key verified the signature, naming both on a mismatch (F85). The commands that write them MUST
  take the name from the signing key's entry in the operator signers and refuse a key with no
  entry. `verify`, `policy check` and `sign` MUST print, for the policy's and `.sops.yaml`'s
  signatures, the name and fingerprint of the entry whose key signed them.

**Verifier: approvals (F83)**

- **FR-019**: The approval format MUST be exactly F83's, version line `mintmark-accept/v1`, with
  either `minted_for` and `name` or, for a sealed file, `path`; plus `from_sha256`, `to_sha256`, a
  non-empty `reason`, `accepted_by` (F85), `accepted_at`, then the signature block, parsed strictly. `reason` is the
  operator's own text, bounded and limited to printable characters; no command fills it from a
  secret file (N2, N3). The plan fixes the grammar.
- **FR-020**: With `--base`, a change that gives a `rotation: forbidden` secret new content MUST
  pass when the new file has an approval, signed by an operator key from the base, whose
  `minted_for`, `name`, `from_sha256` (the base's content hash) and `to_sha256` (the change's)
  all match; the summary lists it first, with the reason (F46, F83). Otherwise it fails as
  milestone 2 provides, naming any approval field that did not match.
- **FR-021**: Every approval in the repository MUST be well-formed and validly signed, and have its
  secret file (check 1); an approval that matches no change under `--base` is inert and does not
  fail the check. Enforcing rollback approvals is the host's (F73, milestone 6).

**Seal and approval commands**

- **FR-022**: `mintmark seal FILE` MUST refuse a file with a receipt, and a file that would fail
  F14 checks 4, 5 or 9, then write and sign its seal (F72). On an already-sealed file whose seal
  still matches, it MUST change nothing. It MUST NOT decrypt (F72).
- **FR-023**: `mintmark seal --all` MUST seal exactly the SOPS files in the repository that have
  neither a receipt nor a seal, list them first and ask once for confirmation (or take `--yes`),
  and be safe to run again (F76).
- **FR-024**: `mintmark accept FILE` MUST compare the file with its version at `--base` (default
  `main`), refuse when no approval is needed, show what will be approved, ask for a reason and
  confirmation, and write `<file>.accept` (F83).

**Operator commands (4.15)**

- **FR-025**: `mintmark edit`, `rekey` and `move` MUST each do what F77, F78 and F79 list, in
  order, and follow section 4.15's shared rules: recipients only from `.sops.yaml`; never run Git;
  finish with `verify` and report its result; `--dry-run` and `--yes`; safe to run again; never
  read, accept or handle a private key, decrypting and re-keying only by running `sops`, which
  finds the operator's age key itself; and no plaintext outside `sops`, as FR-028 states.
- **FR-026**: `rekey` and `move` MUST re-seal each sealed non-dotenv file they re-key, in the same
  run (F72, F78). `move` MUST move a file's receipt, seal or approval with it unchanged.
- **FR-026a**: `rekey` MUST sign `.sops.yaml` and, when the policy's content no longer matches its
  signature, the policy as well, showing both in its plan before asking for confirmation; with
  `--dry-run` it signs nothing (F78 step 3).
- **FR-027**: `rekey` MUST end with the F82 reminder. Its `--server` check arrives with the
  minter (milestones 4 and 5); in this milestone the reminder says to check by hand.
- **FR-028**: Plaintext MUST exist only where `sops edit` puts it; no Mintmark command writes,
  prints or logs a decrypted value (N2, invariant 3).

**`--signed-by` (F70)**

- **FR-029**: `verify --signed-by <fingerprint>` MUST list every policy, `.sops.yaml` and seal it
  finds signed by that key, and nothing else, as text or with `--json`.

**Local test kit and runbooks**

- **FR-030**: `examples/local/` MUST hold a script that, using only the pinned tools, creates the
  throwaway setup of User Story 7 inside one directory it is given, and never writes outside it.
  It generates keys with `age-keygen` and `ssh-keygen`, never with Mintmark (invariant 2). It
  makes no minted file or receipt: it creates only what the operator would (section 14, "No
  shortcuts"). The compose file and a running minter join it in milestone 4.
- **FR-031**: The operator guide MUST gain a runbook, in F80's structure, for each operator task
  this milestone makes possible: first setup steps 2 to 4 and pinning the operator key on a host
  (section 8.1); adding a host; rebuilding a host (re-key); adding, replacing, retiring and
  revoking an operator or master key (F70); moving a service; editing a hand-written secret; and
  deliberately rotating a `rotation: forbidden` secret, as far as CI (F83). Each command's `--help`
  MUST name its runbook. The first-setup runbook MUST give the bootstrap order for an integrating
  repository, since nothing on the base branch can vouch for the first operator key: (1) the
  trust files alone (operator signers, the signed policy and `.sops.yaml`), merged deliberately
  by the operator; (2) the seals from `seal --all`, checked by CI against the keys now on the
  base; (3) `verify --base` made a required check. The runbooks, and the README, MUST make
  clear the two ways to keep the policy: in the repository at `.mintmark/policy.yaml` (no
  setting needed), or elsewhere, with `MINTMARK_POLICY` on the workstation and `--policy` for
  `verify` in CI.

**Tests (N12, the parts that concern this milestone)**

- **FR-032**: Tests MUST cover every N12 item this milestone delivers: security-key operator keys,
  operator recipients, separate hosts, the operator key lifecycle, seals (`verify` only; `render`
  arrives in milestone 6), the operator commands, approvals in CI, and the policy rejections
  (unsigned, untrusted key, wrong namespace, edited after signing).
- **FR-033**: Tests MUST generate every key at run time; security-key signatures, which need a
  device, MUST be produced by a test-only helper, with no private key committed (AGENTS.md).
- **FR-034**: For every command that touches a secret file, tests MUST show that no decrypted
  value appears in its output, and that it never opens the age key file or the operator's SSH
  private key itself.
- **FR-035**: Each acceptance scenario above MUST have at least one automated test, named with the
  requirement it covers.

### Key Entities

- **Policy** (`.mintmark/policy.yaml` and `policy.yaml.sig` by default): the operator-signed
  trust decisions: hosts, each host's recipient source, the path template, naming rules,
  operator recipients (F38). A trust file in CI, accepted when changed with a valid operator
  signature (F59).
- **Signed `.sops.yaml`** (`.sops.yaml.sig`): the operator's signature over who can decrypt each
  path (F42).
- **Operator key**: an SSH public key the operator controls, ideally on a security key; trusted in
  the minter's data directory, each host's pinned operator signers file, and the repository's
  `.mintmark/operator_signers` (F70).
- **Seal** (`<file>.seal`): the operator's signed approval of one hand-written ciphertext (F72).
- **Approval** (`<file>.accept`): the operator's signed approval of one transition of one secret,
  from one content hash to another (F83).
- **Data directory**: the minter's state (N24); in this milestone, only its trusted operator keys.
- **Local test kit**: throwaway keys, signed configuration and a test repository for one
  workstation (section 14).

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Every counterexample in the acceptance scenarios is refused and every legitimate
  case is accepted: 100%, with no skip switch or unsigned mode (section 14, "No shortcuts").
- **SC-002**: A seal or approval made by the operator commands can be checked by hand with
  `ssh-keygen -Y verify` and, for a dotenv file, the F16 hash command; the README shows how (F16).
- **SC-003**: Running any operator command twice in a row leaves the repository exactly as after
  the first run; an interrupted run completed by a second run leaves it as an uninterrupted run
  would.
- **SC-004**: Across all tests, no generated secret value appears in any command's output, and no
  Mintmark process opens an age private key file or an SSH private key file.
- **SC-005**: Someone new to the project, starting from the README, sets up the local test kit and
  completes every runbook this milestone ships that needs no minted file, with `verify` passing
  after each, in under one hour.
- **SC-006**: `policy check` reports every problem in a policy of 50 hosts in under 2 seconds,
  and `verify` on a repository of 1,000 secret files, half of them sealed, with `--base`, stays
  under milestone 2's 10-second bound.
- **SC-007**: Every failure names the file, the check and what to do, for every new failure path:
  unsigned or wrongly signed `.sops.yaml`, policy problems, missing or wrong seals, mismatched
  approvals, and keys in both trust files.

## Assumptions

- **No server in this milestone.** The minter's policy load, `/readyz`, `GET /v1/hosts`, reload
  and `minter-status` (F41's runtime behaviour, F82's server side) arrive in milestones 4 and 5.
  This milestone provides the shared check they will call, and the data directory they will read.
- **Milestone 6 brings `render`, the host ledger and the secrets index** (F71, F73, F81). Until
  then, seals and approvals are checked by `verify` only; rollback approvals are written and
  checked for form and signature, but enforced only on hosts; and `edit`, `rekey` and `move` do
  not update a secrets index, which milestone 6 adds to them along with check 11.
- **`mintmark accept` is in this milestone** because CI's approval check (F83) needs it; the
  break-glass `mintmark ledger accept` is milestone 6's.
- **Security-key tests** use signatures made by a test-only helper in the formats OpenSSH writes,
  each cross-checked with `ssh-keygen -Y verify` as milestone 2 does for receipts; a real device
  is used only in the manual quickstart walk-through, if one is to hand.
- **Operator key types**: only the three F39 names. Others are refused rather than accepted
  silently (N3); widening the list is a product spec change.
- **Re-signing a seal keeps its `sealed_at`**, so a key replacement neither looks like a rollback
  to the host ledger nor makes a seal newer than its content.
- **The test kit needs `age-keygen`** (age 1.4.0 or later, for post-quantum keys by default);
  `scripts/install-tools.sh` gains it at a pinned, checksum-verified version.
- `mintmark edit` uses the operator's `$EDITOR` through `sops edit`; tests set `EDITOR` to a
  script.
- Versions stay at those milestone 2 pinned: SOPS 3.13.3, age 1.4.0 or newer, Go 1.27 or newer.
