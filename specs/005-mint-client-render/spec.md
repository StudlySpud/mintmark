# Feature Specification: The mint client and the deploy step

**Feature Branch**: `claude/project-thread-v441mb`

**Created**: 2026-12-15

**Status**: Draft

**Input**: Milestone 6 of the product spec (`docs/product-spec.md`, section 14). `mintmark mint`,
the client (4.10, 4.11: F49 to F55, F63, and F82's `--list-hosts`); `mintmark render`, the
deploy step on each host (4.14, F71), with the host ledger, its lock and break glass (F73); the
secrets index and `mintmark index` (F81, F14 check 11); and `mintmark trust add` (F58). Issues
folded in: #26 (the ledger follows a secret across a move or a re-mint), #27 (deleting a
`rotation: forbidden` secret needs the operator's signed approval), #28 (the operator vouches for
a forbidden file after the minter's signing key may have been copied), #12 (retiring a service,
and reusing a retired forbidden secret's name), #31 (`MINTMARK_ALLOW_HTTP` for the status
commands) and #33 (the minter's idle memory against the 50 MB budget, N23). Done when the local
test kit runs the whole loop: mint, verify, render, compose up.

**How to read this spec.** The product spec is the source of truth. This spec selects which of
its requirements milestone 6 delivers, fixes the details the product spec leaves to it, and says
how each is shown to work. Where it names a requirement (F71, F73, ...), the product spec's text
applies unchanged and is not repeated here. The feature specs of milestones 2 to 5
(`specs/001-receipt-verify-ci/` to `specs/004-serve-hardening-ops/`) and the as-built reference
(`docs/reference/`) describe what this milestone builds on; what they fix stays fixed unless a
requirement below says otherwise.

## Clarifications

### Session 2026-12-15

- Q: When a service with a `rotation: forbidden` secret is retired, how does each host learn the
  name is free to reuse (#12)? → A: The operator's signed deletion approval (#27) is also the
  retirement. Every host that deploys it marks that secret retired in its ledger, so a later
  mint of the same name for that host deploys without a further approval. Deleting without the
  approval never frees the name. Approvals are small (under 1 KB) and live together in one folder,
  one file per retired secret, never beside other files. Only forbidden secrets need one. They
  may be pruned once every host that held the secret has deployed the deletion: a host that
  never held the secret (a new or rebuilt host) never needs one, and a host that missed it fails
  safe, refusing a reuse until the operator approves it or accepts it at the host.
- Q: When the minter's signing key may have been copied, how does the operator vouch for a
  `rotation: forbidden` file it minted (#28)? → A: With a seal that keeps the secret's details: it
  carries the old receipt's `minted_for`, `name` and `rotation: forbidden` (and names the receipt
  it replaces), signed with the operator key. CI, the host ledger and the change summary keep
  treating the file as the same forbidden secret. Not an ordinary seal, which would drop the
  "never rotate" label.
- Q: What if the minter's idle memory goes over 50 MB once this milestone's code is linked in
  (#33)? → A: Don't stop the build. Most of the figure is library code the binary loads, so the
  total may grow somewhat. The test keeps measuring and reports the figure at each phase; the
  budget is split into the minter's own working memory (held tight) and a looser total, set by the
  plan from the measured figure. Product spec N23 changed.
- Q: Should CI also refuse a rotation whose new receipt is older than the one it replaces, as a
  backstop to the client's replay check (phase 3 re-review J1)? → A: Yes, with a signed rollback:
  a deliberate rollback (a rotation that broke the host, the old value restored) passes with the
  operator's approval for exactly that change (FR-038).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - An agent mints secrets with one command and never sees a value (Priority: P1)

An agent working in a checkout of the infrastructure repository needs three secrets for a new
service. It runs `mintmark mint` with the host, the service, each secret's name, type and size,
and each secret's rotation setting. The client checks the request locally, sends it to the
minter, checks everything that comes back as untrusted, and writes the secret files and receipts
into the checkout, updating the host's secrets index. It prints the paths, names, rotation and
request ID, never a value, and exits with a code that says what happened. The agent commits the
files with its own workflow.

**Why this priority**: The client is how most requesters will mint. Without it, every agent
must build JSON by hand and copy files into place, which is where mistakes happen.

**Independent Test**: Against the local test kit's minter, run `mintmark mint` for several
secrets and confirm the files land in the checkout, `mintmark verify` accepts them, the index
is updated, and no value appears in any output.

**Acceptance Scenarios**:

1. **Given** a running minter and a valid token in `MINTMARK_TOKEN`, **When** the agent mints
   three secrets with every rotation set, **Then** six files are written (three secret files,
   three receipts), the secrets index lists the three secret files with their content hashes,
   `mintmark verify` passes, and the summary names each path, name and rotation and the request
   ID.
2. **Given** a secret with no rotation set, **When** the agent runs `mintmark mint`, **Then**
   the client refuses before sending anything, names the secret, and says to add
   `--rotation NAME=allowed|forbidden` (F44, F49).
3. **Given** an existing secret file at the target path, **When** the agent mints without
   `--replace`, **Then** nothing is written and the message names the existing file; **with**
   `--replace`, the summary names exactly the secrets replaced (F52).
4. **Given** a response whose path climbs out of the checkout (`../`), or whose receipt fails a
   check, **When** the client processes it, **Then** it writes nothing at all, exits with the
   "failed response checks" code and says which check failed (F51).
5. **Given** `--json`, **When** the mint succeeds or fails, **Then** stdout holds one JSON
   document describing the outcome, with the same exit codes.
6. **Given** a server address `http://mint.example.com`, **When** the agent mints without
   `--allow-http` or `MINTMARK_ALLOW_HTTP=1`, **Then** the client refuses before connecting;
   with either set, it proceeds and prints a one-line warning (F63).
7. **Given** no token configured, **When** the minter answers `401`, **Then** the message says
   no token was sent and names `MINTMARK_TOKEN`, `--token-file`, and a platform that injects the
   header (F50).
8. **Given** `--list-hosts` or `--list-types`, **When** the agent runs it, **Then** it prints
   what the minter allows this token, and for hosts also the SHA-256 and signer of the policy and
   `.sops.yaml` the minter has loaded (F55, F82).

---

### User Story 2 - Each host deploys only what verifies, and writes its `.env` (Priority: P1)

The deploy tool on a host runs `mintmark render` before `docker compose up`. `render` takes the
ledger's lock, verifies every secret file under its folder against the keys pinned on the host,
checks the ledger, decrypts the dotenv secret files in scope by running `sops`, refuses duplicate
names, writes the `.env` atomically with mode 0600 and records what it deployed (F71). Any
failure writes nothing, keeps the previous `.env` and exits non-zero, so the deploy stops.

**Why this priority**: This is the security boundary (section 4.3). Until it exists, a forged
file merged past CI would be deployed.

**Independent Test**: With throwaway host keys, render a folder of minted and sealed files and
confirm the `.env` holds every variable; then plant each kind of bad file and confirm `render`
refuses it, writes nothing, and names the file without any value.

**Acceptance Scenarios**:

1. **Given** a host folder with minted files, a sealed hand-written `.env.sops` and pinned keys,
   **When** `render --dir <folder> --out <file outside the checkout>` runs, **Then** the `.env` holds every
   variable, has mode 0600 and LF endings, and the ledger records each secret.
2. **Given** a secret file with no receipt or seal, a receipt signed by a key not pinned on the
   host, an edited file, wrong recipients, or an unsigned `.sops.yaml`, **When** `render` runs,
   **Then** it refuses at the first problem, names the file and the check, and the previous
   `.env` is unchanged.
3. **Given** an encrypted YAML file under the folder, **When** `render` runs, **Then** it is
   verified but not decrypted.
4. **Given** two dotenv secret files in scope that define the same name, **When** `render` runs,
   **Then** it refuses and names both files.
5. **Given** a folder per app, **When** `render --service myapp --include <app>/.env.sops` runs,
   **Then** the `.env` holds only that service's minted secrets and the included file's
   variables, while every secret file under `--dir` is still verified, and ledger entries of
   other services are neither read as deleted nor changed.
6. **Given** a `sops` failure (no host key, wrong key), **When** `render` runs, **Then** it
   writes nothing and reports the file and `sops`'s own error text, which holds no value.
7. **Given** a host whose ledger file is missing, **When** `render` runs without
   `--init-ledger`, **Then** it refuses and says the ledger is gone and how to start a new one;
   **with** `--init-ledger`, it starts an empty ledger and deploys.
8. **Given** two `render` runs on one host at once, **When** both start, **Then** the second
   waits for the first, up to a bounded time, and then refuses with a message naming the lock.

---

### User Story 3 - The host refuses to destroy data or roll back, even past CI (Priority: P1)

A change that rotates a `rotation: forbidden` secret, or brings back an older value, reaches a
host because CI was bypassed or a deletion and a re-mint were split across two changes. The
host's ledger refuses it unless the operator signed an approval for exactly that change, or the
operator, at the host, accepts it with the break glass command (F73, F83).

**Why this priority**: The ledger is what makes rotation protection hold at the boundary rather
than only in CI.

**Independent Test**: Deploy a forbidden secret, then try each bypass: a new value, a new value
under another `minted_for` after a move, a deletion followed by a re-mint, a receipt that now
says `rotation: allowed`, an older receipt. Each is refused; each passes with a matching signed
approval or `mintmark ledger accept`.

**Acceptance Scenarios**:

1. **Given** a deployed forbidden secret, **When** a later deploy brings it with different
   content and no approval, **Then** `render` refuses, naming the secret and how to approve.
2. **Given** a forbidden secret moved to this host and later re-minted here, so its receipt names
   a different `minted_for`, **When** it deploys, **Then** the ledger still recognises it as the
   same secret and refuses the new value without an approval (#26).
3. **Given** a forbidden secret whose new receipt says `rotation: allowed`, **When** it deploys,
   **Then** `render` refuses, even with an approval (#26, F46).
4. **Given** any secret whose receipt or seal is older than the one last deployed for it,
   **When** it deploys, **Then** `render` refuses it as a rollback.
5. **Given** an operator-signed approval matching the ledger's content and the new content,
   **When** it deploys, **Then** `render` accepts and records the new content; the same approval
   does not let a later change through.
6. **Given** a refusal during an incident, **When** the operator runs `mintmark ledger accept
   NAME` on the host and deploys again, **Then** the deploy passes and the ledger records that
   the change was accepted by hand, and when.

---

### User Story 4 - The operator pins the minter's key on a new host (Priority: P1)

Setting up a deploy host, the operator runs `mintmark trust add --server <url> --out
/etc/mintmark/allowed_signers`. It fetches the minter's public signing key once, shows its name
and fingerprint, and writes it only after the operator confirms both match what
`signing-key show` printed on the minter's own host (F58).

**Why this priority**: Without a pinned minter key, a host cannot verify any receipt, so
`render` cannot run.

**Independent Test**: Run `trust add` against the kit's minter with the correct fingerprint and
with a wrong one, and confirm the file is written only in the first case.

**Acceptance Scenarios**:

1. **Given** the fingerprint printed by `signing-key show`, **When** the operator runs `trust
   add` with it, **Then** the key is added with the minter's name as principal, and the file
   gains exactly one line.
2. **Given** a different fingerprint, **When** the operator runs `trust add`, **Then** nothing is
   written and the message shows both fingerprints.
3. **Given** a key already in the file, **When** `trust add` runs again, **Then** it says so and
   leaves the file unchanged.

---

### User Story 5 - A new secret deploys without editing the deploy tool (Priority: P1)

Komodo redeploys a stack only when a file it tracks changes. Each host's secrets folder holds
`mintmark.index`, one line per secret file with its content hash, which `mint`, `move`, `edit`
and `rekey` keep current. The deploy tool tracks that one file, so a new or rotated secret
redeploys the stack, and a re-key, which changes no value, does not (F81).

**Why this priority**: Without the index, a rotated secret would never reach the running app.

**Independent Test**: Mint, rotate, re-key and move secrets, and confirm the index changes only
when content changes; corrupt it and confirm `verify` fails and `mintmark index` repairs it.

**Acceptance Scenarios**:

1. **Given** a mint, a `--replace`, a `move` or an `edit`, **When** it writes files, **Then**
   every affected index lists exactly the secret files under its folder with their content
   hashes, sorted.
2. **Given** a `rekey`, **When** it rewrites recipients, **Then** every dotenv file's index line is
   unchanged (its hash leaves out recipients), so a host of dotenv secrets does not redeploy.
3. **Given** an index that does not match its folder, **When** `verify` runs, **Then** it fails
   (check 11), naming the missing, extra or stale line and saying to run `mintmark index`.
4. **Given** a merge conflict in an index, **When** the requester runs `mintmark index`, **Then**
   it rewrites the index from the files.

---

### User Story 6 - Deleting a forbidden secret needs the operator's approval, and retiring a service is clean (Priority: P2)

Removing a service that held a `rotation: forbidden` secret makes its data unreadable. The
operator approves the deletion with a signed approval that names the secret and the deleted
content, with a reason (#27). CI refuses the deletion without it. Once a service is retired this
way, later reusing one of its names does not surprise anyone (#12).

**Why this priority**: Closes the gap where a forbidden secret is deleted in one change and
minted again, elsewhere, in another, and makes retiring a service a deliberate act.

**Independent Test**: Delete a forbidden secret in a change with and without a deletion approval
and run `verify --base`; then mint the same name again later and deploy it to a host that held
the old one.

**Acceptance Scenarios**:

1. **Given** a change deleting a forbidden secret, **When** `verify --base` runs without a
   matching deletion approval signed by an operator key from the base, **Then** it fails, naming
   the secret and the `mintmark accept` command that approves the deletion.
2. **Given** a matching deletion approval, **When** `verify --base` runs, **Then** it passes and
   lists the approved deletion first, with its reason.
3. **Given** a deletion approval with the wrong `minted_for`, `name` or `from_sha256`, or signed
   by a key not in the base, **When** `verify --base` runs, **Then** it fails and names the
   mismatch.
4. **Given** a retired forbidden secret, **When** a later change mints a new value under the same
   name for a host that deployed the old one, **Then** a host that deployed the deletion approval accepts the new value
   as a new secret, and a host that never saw the approval refuses it, naming the way out (a
   signed approval or `mintmark ledger accept`).
5. **Given** a forbidden secret deleted without an approval (CI bypassed), **When** a host that
   held it deploys the deletion and later a new value under the same name, **Then** the new value
   is refused: deletion alone never frees the name.
6. **Given** retirement approvals that every host has deployed, **When** the operator deletes
   them from the repository, **Then** `verify` and `render` pass, and reusing those names on
   those hosts still works.

---

### User Story 7 - The operator keeps a forbidden file working after the minter's key may have been copied (Priority: P2)

The minter's signing key may have been copied, so its line is removed from every
`allowed_signers` (F34). Rotatable secrets it minted are minted again. A `rotation: forbidden`
secret cannot be, without losing its data. The operator checks its content against a record
from before the suspected copy and vouches for the file with the operator key, so CI and hosts
keep accepting it and it keeps its forbidden protection (#28).

**Why this priority**: Without it, a copied key leaves every forbidden file failing verification
with no way back.

**Independent Test**: Mint a forbidden secret, remove the minting key from the trusted keys,
confirm `verify` and `render` fail, have the operator vouch for the file, and confirm `verify
--base`, `render` and the ledger accept it, still as a forbidden secret.

**Acceptance Scenarios**:

1. **Given** a forbidden file whose receipt's key is no longer trusted, **When** the operator
   vouches for it, **Then** the command first shows the file's content hash next to the hash in
   the receipt and asks the operator to confirm it against a record from before the suspected
   copy (Git history or the host ledger).
2. **Given** the vouched file, **When** `verify --base` runs, **Then** the switch is reported as
   "vouched for by the operator", neither a rotation nor a deletion.
3. **Given** the vouched file, **When** a host deploys it, **Then** the ledger recognises it as
   the same secret, with its forbidden protection intact.
4. **Given** the vouched file, **When** anyone later gives it new content, **Then** CI and the
   host refuse it exactly as for a minted forbidden secret: only a signed approval (F83) or break
   glass lets it through, and a new seal alone does not.

---

### User Story 8 - The whole loop runs on one workstation (Priority: P2)

The local test kit, extended, mints with `mintmark mint`, verifies, renders with a throwaway
host key and starts a demo app with `docker compose up`, which receives its secrets through the
rendered `.env` (section 14).

**Why this priority**: It is the milestone's "done when", and how every later change is tried.

**Independent Test**: Run the kit from a clean checkout and see the demo app report that each
secret it expects is present, never its value.

**Acceptance Scenarios**:

1. **Given** a fresh workstation with the pinned tools, **When** the kit's loop runs, **Then**
   mint, verify, render and compose up each succeed in order, and the demo app reports each
   expected variable present by name only.
2. **Given** CI, **When** the image job runs, **Then** it runs the same loop with Docker.

---

### User Story 9 - One plain-HTTP rule for every Mintmark client (Priority: P3)

`minter-status`, `rekey --server` and `trust add` honour `MINTMARK_ALLOW_HTTP=1` exactly as the
mint client does, warning on every call (#31).

**Independent Test**: With the variable set, each command reaches an `http://` minter on another
address and prints the warning; without it, each refuses.

**Acceptance Scenarios**:

1. **Given** `MINTMARK_ALLOW_HTTP=1`, **When** any of the four commands calls a plain-HTTP
   address that is not loopback, **Then** it proceeds and prints the warning once per call.

---

### Edge Cases

- A response that names a path for a host other than the one requested, a duplicate path, or a
  path at an existing directory: refused, nothing written.
- A response receipt whose `name`, `service`, `minted_for` or `rotation` differs from the
  request: refused as a failed response check.
- The client is interrupted halfway through writing: nothing is renamed into place until every
  file is written and checked, so an interruption before then leaves only temporary files, which
  the next run removes. An interruption during the final renames (a moment) can leave a partial
  set, which `verify` refuses (a secret file without its receipt, or an index that does not match)
  so it cannot be committed unnoticed; minting again with `--replace` repairs it.
- `--dry-run` on the client: the minter validates and nothing is written.
- `render --out` points outside `--dir`, at a directory, or at a symlink: allowed only for a
  regular file path; a symlink at the destination is refused rather than followed. An `--out`
  inside the checkout must be ignored by Git, else `render` refuses before doing anything (exit 2),
  saying to add it to `.gitignore` or write it outside the checkout: a plaintext output that Git
  does not ignore can be committed (verify also refuses a plaintext file named exactly `.env`; any
  other name relies on this check alone). The temporary file it
  writes beside `--out` (`*.mintmark-tmp-*`) must be ignored too, or it refuses the same way and names
  the `.gitignore` line (re-review R-J1, the operator's choice).
- A ledger that does not parse, or that holds an unknown field: `render` refuses and says how to
  recover (restore from backup, or start again with `--init-ledger`, accepting the loss of
  protection until the next deploy).
- `render` killed while holding the lock: the lock is released by the operating system, so the
  next run does not wait for a dead process.
- A secret deleted from the repository: the ledger keeps its record; it is not an error to deploy
  without it. A move away from this host looks the same to this host and is treated the same.
- A host rebuilt: `--init-ledger` accepts what the repository holds, which is what rebuilding
  means.
- `mintmark ledger accept NAME` for a name not refused by the last run, or with no ledger: it
  refuses and says what it found.
- An index that lists a file outside its folder, a non-secret file, a line with LF errors, or an
  unsorted list: check 11 fails.
- A secret file in a host folder with no index at all: not an error for `verify` (the index is
  created by the first mint into that folder); `mintmark index <folder>` creates one. But with
  `--base`, a change that deletes an index the base has while its folder still holds secret files
  fails check 11, since the deploy tool would stop hearing of changes; deleting the index with
  every secret file under it passes (phase 2 review M2, the operator 2026-12-15), and so does moving
  it to another folder level when an index in the same change lists every one of those files
  (re-review F2, the operator 2026-12-15). Moving an index means pointing the deploy tool (Komodo's
  `config_files`) at its new path.
- `trust add` against a server that answers something that is not a single valid public key, or
  redirects: refused, nothing written.
- The minter's idle memory exceeds 50 MB after this milestone's code is linked in (#33): allowed,
  within the plan's looser total; the figure is reported.

## Requirements *(mandatory)*

### Functional Requirements

**The mint client (`mintmark mint`)**

- **FR-001**: `mintmark mint` MUST implement F49 to F55 and F63 as written, against the API of
  section 5 as built in milestones 4 and 5 (`docs/reference/mint-api.md`).
- **FR-002**: Before sending, the client MUST check the request against the same rules the
  minter applies (section 5.2), so an invalid name, type, size, comment, rotation or duplicate
  fails locally with the rule named and what to do.
- **FR-003**: The client MUST treat the response as untrusted (F51): every path relative, no
  `..`, inside `--repo` after resolving symlinks; each receipt and secret file passing every
  single-file check of `verify` (checks 1 to 6 and 10 for the files written); each receipt's
  `name`, `service`, `minted_for` and `rotation` equal to the request; and the receipt's
  signature valid when an `allowed_signers` file is given with `--allowed-signers` or found at
  the repository's conventional path (`.mintmark/allowed_signers`). When neither is available, it
  MUST say that the signature was not checked.
- **FR-004**: Any failure in any file MUST write nothing (F51): every file is written and checked
  before any is put in place, and the index is updated last (see Edge Cases for an interruption
  during the final step).
- **FR-005**: The client MUST refuse to overwrite an existing secret file without `--replace`,
  and with it MUST name exactly the secrets replaced (F52). It MUST NOT run Git (F53).
- **FR-006**: Exit codes MUST distinguish success, invalid input, refused by the server, failed
  response checks and could not reach the server (F54); the reference fixes the numbers.
- **FR-007**: The server address MUST come from `--server` or `MINTMARK_URL`; the token only from
  `MINTMARK_TOKEN` or `--token-file`, never a flag; with none, no `Authorization` header is sent
  (F50). `HTTPS_PROXY`, `NO_PROXY` and a custom CA bundle MUST be honoured.
- **FR-008**: `--list-hosts` and `--list-types` MUST call `GET /v1/hosts` and `GET /v1/types`
  and print the result, including, for hosts, the loaded trust files' hashes and signers (F55,
  F82), with `--json` giving the same as JSON. Text from the server is filtered for printable
  characters before it reaches a terminal.
- **FR-009**: The client MUST update the secrets index of every folder it writes into (F81).

**The deploy step (`mintmark render`)**

- **FR-010**: `mintmark render` MUST implement F71's steps in order, stopping at the first
  failure, with `--dir`, `--out`, `--service` and `--include` as F71 describes.
- **FR-011**: The pinned key files MUST default to `/etc/mintmark/allowed_signers` and
  `/etc/mintmark/operator_signers`; flags MAY point elsewhere (for the test kit and tests), but
  `render` MUST NOT read trust from the repository: `.sops.yaml` and the policy are used only once
  their signature verifies against the pinned operator keys (F14 check 8).
- **FR-012**: `render` MUST decrypt only by running `sops decrypt` with input type dotenv, never
  open, accept or read a private key or pass one to `sops`, and hold plaintext only in memory and
  in the `.env` it writes (invariants 2 and 3).
- **FR-013**: The `.env` MUST be written atomically (a temporary file in the same folder, mode
  0600, renamed into place), with LF endings; on any failure the previous `.env` MUST be left as
  it was and no temporary file left behind.
- **FR-014**: Output, errors and logs from `render` MUST name files and variables, never values;
  `sops`'s error text is passed through only after a check that it holds no value read in this
  run (N2).
- **FR-015**: `render` MUST run `sops` once per file unless measurement on a host of twenty
  services with four secrets each shows the time matters (see SC-005), in which case the plan
  MUST batch it.

**The host ledger**

- **FR-016**: The ledger MUST live at `/var/lib/mintmark/ledger.json` by default (a flag MAY
  point elsewhere), hold no values, and record for each secret what F73 lists. Its format MUST be
  versioned and parsed strictly; an unknown field or version fails closed.
- **FR-017**: A minted secret's ledger identity MUST be its variable name on this host, recording
  the receipt's `minted_for` and `service` alongside, so a secret that was moved here and then
  re-minted under a new `minted_for` is still the same entry (#26). A sealed file's identity MUST
  be its path (F73).
- **FR-018**: Before decrypting, `render` MUST refuse, with the secret named and the way out
  stated: a forbidden secret whose content differs from the ledger's; a forbidden secret whose
  new receipt says `rotation: allowed` (refused even with an approval, #26); and any secret whose
  receipt or seal is older than the one the ledger last recorded for it (a rollback).
- **FR-019**: A refused change MUST pass when an approval (F83) signed by a pinned operator key
  names the ledger entry's identity, the ledger's content hash as `from_sha256` and the new
  content hash as `to_sha256`. Once recorded, the approval MUST let nothing else through.
- **FR-020**: `mintmark ledger accept NAME` (or a sealed file's path) MUST, on the host, record
  the content currently in the repository for that secret as accepted, after showing the change
  (old and new hash, and the receipt or seal details), so the next `render` passes. It MUST take
  the ledger's lock, and the ledger MUST record that the acceptance was by hand, and when.
- **FR-021**: The ledger MUST be locked for every read-modify-write (F73), waiting up to a bounded
  time (default 60 seconds, configurable) before refusing; the lock MUST be released if the
  holder dies.
- **FR-022**: `render` MUST refuse when the ledger file is missing unless `--init-ledger` is
  given; with it, an empty ledger is created and the run continues. A ledger that exists is never
  overwritten by `--init-ledger`.
- **FR-023**: A run with `--service` MUST read and update only the entries in its own scope
  (F73). A secret no longer present MUST stay in the ledger as a record.

**The secrets index**

- **FR-024**: `mintmark.index` MUST be one line per secret file under its folder, path relative to
  the folder, one space, content hash (F65 for dotenv; whole-file SHA-256 otherwise), sorted
  bytewise, LF endings, no other content. Its folder is the one the path template puts a host's
  services in.
- **FR-025**: `mint`, `move`, `edit`, `seal` and `rekey` MUST keep every affected index current (F81).
  `mintmark index [folder...]` MUST rewrite indexes from the files, creating one where asked.
- **FR-026**: `verify` MUST fail when any index does not list exactly the secret files under its
  folder with their current content hashes (check 11), naming each difference and the
  `mintmark index` fix; and, with `--base`, when the change deletes an index the base has while
  its folder still holds secret files that no other index in the change lists.

**Pinning the minter's key**

- **FR-027**: `mintmark trust add` MUST implement F58: fetch `GET /v1/signing-key` once, show the
  name and fingerprint, and append the key with the name as principal only after confirmation.
  Confirmation MUST be either `--fingerprint <SHA256:...>` matching exactly, or an interactive
  yes on a terminal; with neither, it refuses. F63's plain-HTTP rule applies.

**Deleting a forbidden secret and retiring a service (#27, #12)**

- **FR-028**: `mintmark accept` MUST gain a deletion form: an approval that binds the deleted
  secret's `minted_for`, `name` and content hash, with a reason, signed by the operator. Its
  plan MUST show what is deleted and, for a forbidden secret, that the data it protects becomes
  unreadable. Deletion approvals MUST all live in one folder of the repository, one file per
  deleted secret at a path derived from its `minted_for` and `name`, each under 1 KB. Whether it
  is a new format version the plan settles (F61).
- **FR-029**: `verify --base` MUST refuse a change that deletes a forbidden secret without a
  matching deletion approval signed by an operator key from the base, and MUST list each approved
  deletion first, with its reason. A deletion approval is required only in the change that
  deletes the secret. A secret removed and replaced in the same change is judged as a rotation
  (F46), not a deletion.
- **FR-030**: A deletion approval is also the retirement (#12). When `render` finds a valid
  deletion approval, signed by a pinned operator key, whose `minted_for`, `name` and content hash
  match a ledger entry for a secret no longer present, it MUST mark that entry retired; a later
  secret under that name is then judged as new. Deleting alone MUST never be enough to let a new
  value of a forbidden secret through on a host that deployed the old one. A deletion approval
  that matches nothing in the ledger is inert, not an error. Removing deletion approvals from the
  repository later MUST NOT fail `verify` or `render` and MUST NOT undo a retirement already
  recorded. The operator guide says when pruning them is safe (every host that held the secret
  has deployed the deletion) and what happens on a host that missed one (it refuses a reuse until
  approved).

**Vouching for a forbidden file after a copied key (#28)**

- **FR-031**: The operator MUST be able to vouch for a minted file with the operator key, in place
  of its receipt, after checking its content hash against the receipt and a record from before
  the suspected copy. The vouching is a seal that carries the replaced receipt's `minted_for`,
  `name` and `rotation` and identifies the receipt it replaces; its format (a new seal version or
  its own namespace) the plan settles (F61). For a dotenv file its content hash is computed as for
  a receipt, so a later re-key keeps it. The vouched file MUST keep its forbidden protection in CI (F46) and on
  hosts (F73), and `verify --base` MUST report the switch as neither a rotation nor a deletion,
  provided the content is unchanged and the operator's signature is by a key from the base.
- **FR-038**: `verify --base` MUST refuse a secret's new content whose receipt was minted before
  the receipt it replaces, whatever its rotation, unless an operator approval for exactly that
  change (`mintmark accept`, F83) is committed with it; the same second passes. A value replayed
  from the repository's history is always older than the one it replaces, so CI catches it
  whatever the client's clock says (F46).
- **FR-032**: The operator guide's "Replacing the minter's signing key" runbook MUST walk this
  step, replacing its current "no recovery path yet" text.

**Plain HTTP and memory (#31, #33)**

- **FR-033**: `minter-status`, `rekey --server` and `trust add` MUST honour `MINTMARK_ALLOW_HTTP=1`
  as `mint` does, printing the warning on every call (#31).
- **FR-034**: The minter's idle-memory test (N23) MUST still run and print its figures. It MUST
  hold the minter's own working memory to a tight limit and the total to a looser one, both set by
  the plan from the measured figures (#33). The figures MUST be reported at the end of each
  build phase; going over 50 MB in total does not stop the build.

**Test kit and documentation**

- **FR-035**: The local test kit MUST run mint (with `mintmark mint`), verify, render (with a
  throwaway host age key and pinned keys under the kit's own folder) and compose up with a demo
  app that reports each expected variable present by name only. Where Docker is missing, the kit
  MUST run everything up to and including render, and say that compose up was skipped. CI's image
  job MUST run the whole loop.
- **FR-036**: Following the milestone's quickstart MUST walk every runbook this milestone adds or
  changes: deploying with `render` (Komodo and a plain shell), setting up a host (`trust add`,
  `trust add-operator`, `--init-ledger`), a refused deploy and both ways past it (signed approval
  and break glass), a rebuilt host, deleting a forbidden secret and retiring a service, reusing
  a retired name, and vouching for a forbidden file after a copied key.
- **FR-037**: The as-built documentation MUST be written (section 14): reference pages for the
  mint client, `render`, the ledger file, the index format, `trust add`, `ledger accept` and the
  deletion approval; the README's integration section and Komodo walkthrough; and the operator
  guide's runbooks. Statements in existing docs that say these arrive "in milestone 6" MUST be
  updated.

### Key Entities

- **Mint client run**: one request, its local checks, the minter's response and the files it
  writes; outcome named by exit code.
- **Host ledger**: per host, a versioned record of what was last deployed per secret: identity,
  `minted_for`, `service`, content hash, rotation, `minted_at` or `sealed_at`, and how the
  current content was accepted (deployed, signed approval, accepted by hand).
- **Ledger lock**: exclusive, held by one `render` or `ledger accept` at a time on a host.
- **Secrets index**: per host secrets folder, the list of secret files and their content hashes.
- **Deletion approval**: the operator's signed record that a named secret, with given content, is
  deleted on purpose, with a reason; also retires the name on every host that deploys it.
- **Operator vouching for a minted file**: a seal by the operator standing in for a receipt whose
  key is no longer trusted, for unchanged content, keeping the secret's `minted_for`, `name` and
  `rotation`.
- **Pinned key files**: `/etc/mintmark/allowed_signers` and `/etc/mintmark/operator_signers` on
  each host, placed by the operator, never deployed from the repository.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: An agent with only `mintmark mint --help`, a token and the host and service names
  mints a working set of secrets on the first try, and every mistake it can make in the request
  is reported before anything is sent, with what to do next.
- **SC-002**: Every forged, edited, mis-keyed, rolled-back or forbidden-changed file in the test
  matrix is refused by `render` with nothing written, and every test run is checked for values
  leaking into output, logs, errors and the ledger: zero leaks.
- **SC-003**: Every bypass of rotation protection listed in User Story 3 and issues #26 and #27
  is refused on the host without the operator's signature or break glass, and passes with it.
- **SC-004**: A deploy tool tracking only `mintmark.index` redeploys on every new or rotated
  secret and on no re-key, in the test matrix.
- **SC-005**: `render` of a host with twenty services of four secrets each completes in under 15
  seconds on an ordinary host; the figure is measured and recorded.
- **SC-006**: From a clean checkout, the test kit's loop (mint, verify, render, compose up)
  completes with one command and no hand edits.
- **SC-007**: The minter's idle working memory and total stay within the limits the plan sets
  (N23), and the measured figures are reported to the operator.

## Assumptions

- The minter, its API and its responses are as built in milestones 4 and 5; this milestone adds
  no endpoint. `trust add` uses `GET /v1/signing-key`, which the public route forwards (`/v1/*`).
- `render` runs on Linux hosts, as the Komodo reference setup does (section 8). The ledger lock
  uses the operating system's file locking.
- `render` and `ledger accept` need `git` and `sops` on the host, as `verify` needs `git`: the
  repository is read as Git would commit it, so a rendered `.env` is never read as input.
- The host's age key is found by `sops` itself (`SOPS_AGE_KEY_FILE` or its default location).
- Mintmark has never been deployed, so no existing ledger, index or approval needs migrating.
- The agent skill (F56, F57) is milestone 7's; this milestone makes `--help` and errors complete
  enough for it.
- A host cannot tell a secret moved away from one deleted; both leave a record in its ledger. A
  later reuse of a moved-away forbidden name on that host needs an approval or `ledger accept`,
  since a move carries no deletion approval; the operator guide says so.
