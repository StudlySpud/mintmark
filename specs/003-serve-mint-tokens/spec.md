# Feature Specification: `mintmark serve`, minting with tokens

**Feature Branch**: `claude/project-thread-xzcb2z`

**Created**: 2026-12-13

**Status**: Draft

**Input**: Milestone 4 of the product spec (`docs/product-spec.md`, section 14). `mintmark
serve`: configuration and startup checks (6.1 to 6.3), the signing key (4.6), host recipients
from the signed policy (4.5), API tokens and their admin commands (4.4), and `POST /v1/mint`
(4.1, section 5), with the process-level protections in N8. The SOPS compatibility tests (N12)
arrive with this first encryption code. Signed trust files are ordered (F86): the minter loads
the policy and `.sops.yaml` only in order, and milestone 3's `policy check`, `verify`, `sign` and
`rekey` gain the same rule. Outcome: an authorised `curl` against the local test kit mints a
file that `mintmark verify` accepts. The test kit gains the minter, and the runbooks for moving a
service and deliberately rotating a `rotation: forbidden` secret are walked by hand against it
(issue #19). Issue #10 is settled: `.sops.yaml` rules stay matched with SOPS's own `config`
package (section 12).

**How to read this spec.** The product spec is the source of truth. This spec selects which of
its requirements milestone 4 delivers, fixes the details the product spec leaves to it, and says
how each is shown to work. Where it names a requirement (F1, N8, ...), the product spec's text
applies unchanged and is not repeated here. The feature specs of milestones 2 and 3
(`specs/001-receipt-verify-ci/`, `specs/002-operator-signed-policy/`) and the as-built reference
(`docs/reference/`) describe the receipt format, the verifier, the policy and the operator
commands this milestone builds on; what they fix stays fixed unless a requirement below says
otherwise.

## Clarifications

### Session 2026-12-13

- Q: How should the minter offer native TLS without handling a private key, as invariant 2
  requires? → A: Native TLS stays, as an equal choice to a reverse proxy, and the minter's own TLS
  key is the one named exception to invariant 2: loaded only by Go's standard TLS library in one
  package, never logged, refused when readable by group or others. It protects transport only:
  it decrypts no secret and signs nothing verification trusts. It is built with configuration
  reload in milestone 5, so a renewed certificate needs no restart. Product spec N22, sections
  3.4, 6.3, 9 and 14, the constitution (3.0.0) and AGENTS.md changed first.
- Q: How should the local test kit start the minter? → A: Both. The quickstart and the tests run
  `mintmark serve` as a local process, so the kit needs no Docker; a compose file with a locally
  built image shows the hardened container of N8 and section 7.4 (non-root, read-only root, no
  capabilities, `no-new-privileges`), with `ssh-keygen` in the image for the signing
  key. The published, signed image is still milestone 7's.
- Q: Should `token create` accept a host the signed policy doesn't name? → A: No, it refuses,
  with no flag to allow it: the likely cause is a typo, and a token for a new host is issued
  after the signed policy adds it. It checks against the same validly signed policy the minter
  loads, and refuses when there is none. Product spec F22 changed first.

### Session 2026-12-14

- Q: Should a policy without the F86 keys still be accepted once, as an upgrade? → A: No. Nothing
  has been deployed, so the keys are required from the start, with no upgrade path.
- Q: Should a policy name its repository? → A: Yes. One operator key may sign policies for
  several repositories, so the policy carries a signed `repository`, and every reader with an
  expected repository refuses another. Product spec F86 changed first.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - An agent mints a secret it never sees, and CI accepts it (Priority: P1)

An agent holding a token sends `POST /v1/mint` for `myapp` on `app-host-02`, asking for a JWT
secret and a data key. The minter generates each value, encrypts each to the host's recipients
from the signed policy and `.sops.yaml`, signs a receipt for each, and returns the files, their
paths and receipts. The agent writes them byte for byte into the repository and opens a pull
request; `mintmark verify --base` passes it. The agent never held a value, and the minter kept
none.

**Why this priority**: This is the product. Milestones 2 and 3 built the half that checks; this
builds the half that makes, and its outcome is the milestone's (section 14).

**Independent Test**: Start `mintmark serve` with a signed policy, a trusted operator key and a
token, all made with throwaway keys; mint with `curl`; write the response's files into a test
repository; run `verify` and `verify --base`; decrypt each file with the pinned `sops` and each
recipient's key.

**Acceptance Scenarios**:

1. **Given** a ready minter and a token permitted for `app-host-02`, **When** a valid request for
   two secrets is sent, **Then** the response is `201` with one entry per secret in request order,
   each with `name`, `rotation`, `path` (from the path template, F6), `file`, `receipt_path` and
   `receipt`, plus `request_id` and `signing_key_fingerprint` (section 5.3).
2. **Given** that response written into a repository holding the minter's key in
   `.mintmark/allowed_signers`, **When** `mintmark verify` runs, with and without `--base`,
   **Then** it passes, and the summary lists each file as newly minted with its `minted_for`
   (F14, F59).
3. **Given** each minted file, **When** it is decrypted with the pinned `sops` and each
   recipient's key, **Then** it yields exactly one line, `NAME=value`, with a value of the
   requested type and size and no character that needs quoting in dotenv (F3, F4, N12).
4. **Given** each receipt, **When** it is read, **Then** it is exactly F11's format with the
   token's name as `requester`, the configured name as `minted_by` (F84), the requested
   `rotation` and `comment`, and a signature `ssh-keygen -Y verify` accepts under `mintmark/v1`
   with the minter's public key (F11 to F13, F65).
5. **Given** a host whose `.sops.yaml` rule sets `unencrypted_suffix` or `encrypted_regex`,
   **When** a secret is minted for it, **Then** every value is still encrypted (F5, N12).
6. **Given** two identical requests, **When** both are sent, **Then** every value differs between
   them (F10).
7. **Given** a mint, **When** the minter's logs and its data directory are inspected afterwards,
   **Then** no generated value appears in either, at every log level (F8, N2).

---

### User Story 2 - The minter refuses what it should, and says nothing it shouldn't (Priority: P1)

Requests with a missing or wrong token, a host the token may not use, an unknown field, a name
that breaks a rule, an oversized body or the wrong content type are each refused with the
section 5.4 response, never echoing a submitted value. A token holder cannot tell an unknown
host from one it may not use.

**Why this priority**: The minter faces untrusted requesters by design. Strict input (N3) and the
error contract (5.4) are what keep a request from carrying a value in, choosing a recipient, or
learning which hosts exist.

**Independent Test**: Against a running minter, send one request per counterexample (and fuzz
the request parser), checking status, error code, detail and that nothing was minted or logged
with a value.

**Acceptance Scenarios**:

1. **Given** no `Authorization` header, a malformed token, an unknown token, an expired token or
   a revoked one, **When** any token-authenticated request is sent, **Then** each gets the same
   `401 unauthorized` response (F18, 5.4).
2. **Given** a token permitted for `app-host-01` only, **When** it asks for `app-host-02`, and
   **when** it asks for a host the policy does not name, **Then** both get the same `403
   host_not_permitted` (F22, F27).
3. **Given** a request breaking any one rule of section 5.2 (unknown field, duplicate key, a field
   of the wrong type, invalid UTF-8, a name failing its pattern, starting with `SOPS_`, ending in
   an unencrypted suffix, lacking the service prefix, a duplicate name, a missing or out-of-bounds
   `bytes`/`length`, a `bytes` on `uuid`, a comment with a control or format character or a
   leading space, a missing `rotation`, 0 or 33 secrets), **When** it is sent, **Then** it gets
   `400 invalid_request` naming the field and rule and no submitted value, and nothing is minted
   (N3, 5.2, 5.4).
4. **Given** a body over 16 KiB, or a content type other than `application/json`, **When** it is
   sent, **Then** it gets `413 too_large` or `415 unsupported_media_type` (5.4).
5. **Given** any path other than those this milestone routes, or a routed path with another method,
   **When** it is requested, **Then** it gets `404` or `405` with no detail (5.1).
6. **Given** a request with `"dry_run": true`, **When** it is sent, **Then** the response gives each
   file's `path` and `receipt_path` and no file or receipt, and nothing is generated (F9).
7. **Given** every response, success or failure, **When** its headers are inspected, **Then** it
   has `Cache-Control: no-store` and no server or version banner (N9).

---

### User Story 3 - The operator issues, lists and revokes tokens, and can stop everything at once (Priority: P1)

The operator creates a token for `agent-cloud` limited to two hosts, from inside the container.
The full token is shown once. `token list` shows who has which token, its hosts, expiry and last
use, never the token itself. When an agent is suspected of misuse, the operator revokes its
token; in an emergency, `token revoke --all` stops all minting at once, and stays in force
across restarts.

**Why this priority**: Minting is only usable with tokens, and section 14 requires tokens to
arrive with minting.

**Independent Test**: On a data directory, run the token commands; then start the minter and
check each token's effect on `POST /v1/mint`, including a revocation while the minter runs.

**Acceptance Scenarios**:

1. **Given** a data directory, **When** `mintmark token create --name agent-cloud --hosts
   app-host-01,app-host-02` runs, **Then** it prints a token of the form `mmk_<id>_<secret>` once,
   with its id, hosts and expiry (365 days by default), and stores only its SHA-256 hash with its
   metadata (F20, F21, F23).
2. **Given** a name held by a token that is not revoked, or a name failing
   `^[a-z0-9][a-z0-9-]{0,62}$`, **When** `token create` runs, **Then** it refuses; once that token
   is revoked the name can be issued again, under a new id (F19). **When** `token rotate <name>`
   runs, **Then** a new token with the same name and hosts is issued and the old one revoked in
   one step (F25).
3. **Given** `--no-expiry`, **When** `token create` runs, **Then** the token never expires and
   `token list` shows it as such; without it, a token past its expiry is refused (F23).
4. **Given** tokens in several states, **When** `token list` runs, **Then** it shows each token's
   id, name, hosts, created, expires, last used and revoked state, and never a token or its hash
   (F19, F26).
5. **Given** a running minter and a token in use, **When** `token revoke <id>` runs, **Then** the
   next request with that token is refused, with no restart (F24).
6. **Given** a running minter, **When** `token revoke --all` runs, **Then** every token is refused
   from the next request on, including after the minter restarts (F24).
7. **Given** a host named in `--hosts` that the loaded, validly signed policy does not name,
   or no valid policy at all, **When** `token create` runs, **Then** it refuses, naming the host
   (or saying to sign the policy first), and creates nothing (F22).

---

### User Story 4 - A new minter starts safely and tells the operator what it still needs (Priority: P1)

The operator deploys the minter with `mintmark.yaml` and a policy not yet signed. It stays up,
mints nothing, and says why. The operator trusts their key with `operator-key add` and signs the
policy and `.sops.yaml`; the minter becomes ready on its next start. A configuration it can never
run with makes it exit at once. On first start it generates its signing key, or uses one the
operator supplied, and `signing-key show` prints the line to pin.

**Why this priority**: A minter that starts in an unsafe state, or that exits when the fix needs
`docker exec`, cannot be set up (section 6.3, 8.1).

**Independent Test**: Start `mintmark serve` with each fatal and each not-ready condition and
check whether it exits or stays up refusing mints with `503 not_ready`; then fix each and restart.

**Acceptance Scenarios**:

1. **Given** a `mintmark.yaml` that does not parse, has an unknown key, or lacks a valid `name`;
   a supplied signing key file readable by group or others; a data directory that is not
   writable; or `/etc/sops/audit.yaml` present, **When** `mintmark serve` starts, **Then** it
   exits non-zero naming the cause (6.3).
2. **Given** no trusted operator key; a missing, unsigned, wrongly signed or edited policy or
   `.sops.yaml`; a policy failing F62's checks; or a policy whose `sops_config_sha256` does not
   match `.sops.yaml` (F86), **When** `mintmark serve` starts, **Then** it stays up, logs the
   cause, and answers every mint with `503 not_ready` (6.3, F41, F42).
3. **Given** an empty data directory and no supplied key, **When** the minter starts, **Then** it
   generates an Ed25519 signing key with mode 0600 and logs its public key and fingerprint; on
   the next start it uses the same key (F31).
4. **Given** a supplied signing key file, **When** the minter starts, **Then** it signs with that
   key and generates none (F31).
5. **Given** a running minter, **When** `GET /v1/signing-key` is requested without a token, and
   **when** `mintmark signing-key show` runs in the container, **Then** both give the minter's
   name, public key, fingerprint and the `allowed_signers` line with the name as principal and
   `namespaces="mintmark/v1"`, and neither ever gives the private key (F32, F33).
6. **Given** a running minter, **When** its process is inspected, **Then** it is not dumpable and
   its core-dump limit is zero, whatever the limits it was started with (N8).
7. **Given** a minter started with no subcommand, **Then** nothing starts: `mintmark` alone prints
   help (N23).

---

### User Story 5 - An older signed policy or `.sops.yaml` cannot be brought back (Priority: P1)

The operator removed a leaked recipient from `.sops.yaml`, re-keyed and signed. Later a pull
request restores the older `.sops.yaml` and its signature from history, or both the older policy
and `.sops.yaml`. CI refuses it, and so does the minter, though every signature in it is valid.

**Why this priority**: F86 is a must, decided at the start of this milestone (issue #20), and the
minter is the component whose behaviour it protects: new mints to a removed recipient.

**Independent Test**: Build a repository history with two signed policy and `.sops.yaml` pairs;
run `verify --base`, `policy check` and the minter against restored older files.

**Acceptance Scenarios**:

1. **Given** a policy and `.sops.yaml` signed together by `mintmark sign`, **When** the policy is
   read, **Then** it has a `serial` one greater than the base's (1 for a first policy) and a
   `sops_config_sha256` equal to `.sops.yaml`'s hash; `mintmark rekey` does the same, and signs the
   policy every time it signs `.sops.yaml` (F86, F75, F78).
2. **Given** a `.sops.yaml` that does not match the policy's `sops_config_sha256`, **When**
   `policy check`, `verify` or the minter reads them, **Then** each refuses, naming both files and
   saying to sign them together (F86).
3. **Given** a change that restores an older signed `.sops.yaml` alone, **When** `verify --base`
   runs, **Then** it fails on the hash; **given** one that restores an older signed pair, **Then**
   it fails because the policy's `serial` is not greater than the base's (F86, F59).
4. **Given** a minter that has loaded a policy with `serial` 7, **When** it restarts with a policy
   of `serial` 6, or of `serial` 7 with different bytes, **Then** it refuses it as F41 does and is
   not ready; with `serial` 8 it loads it and records 8 (F86).
5. **Given** a minter with an empty data directory, **When** it loads a validly signed policy,
   **Then** it accepts it and logs its `serial` and hash, for the operator to check (F86, N24).
6. **Given** a policy without `serial`, `sops_config_sha256` or `repository`, or with a `serial`
   that is not a positive integer, **When** any reader parses it, **Then** it fails naming the
   key (N3, F86).
7. **Given** a policy validly signed for repository `acme/other`, copied into `acme/app`, **When**
   CI runs `verify --base main --repository acme/app` or a minter configured with `repository:
   acme/app` loads it, **Then** it is refused, naming both repositories (F86).

---

### User Story 6 - A newcomer runs the whole minting path on one computer (Priority: P2)

Someone new runs the local test kit. It now starts the minter on their machine with the kit's
signed policy, trusted operator key and signing key, and issues a token. They mint with `curl`,
write the files into the kit's repository, and `verify` passes. They then walk the runbooks for
moving a service and deliberately rotating a `rotation: forbidden` secret, which needed a minted
secret and could not be walked in milestone 3 (issue #19).

**Why this priority**: Section 14 requires every milestone to be exercised end to end on one
workstation; F80 requires each runbook checked against the kit. It adds no new check.

**Independent Test**: Run the kit on a clean machine with the pinned tools, follow the
quickstart, and walk both runbooks as written.

**Acceptance Scenarios**:

1. **Given** the pinned tools, **When** the kit's script runs, **Then** besides milestone 3's
   output it gives the minter a data directory trusting the operator key, the kit's signing key
   supplied in its configuration, a `mintmark.yaml`, a token for a test requester, and a way to
   start and stop the minter both as a local `mintmark serve` process and as a container from
   a compose file with a locally built image; the script still makes no minted file itself
   (section 14, "No shortcuts").
2. **Given** the kit's minter running, **When** the quickstart's `curl` mints a secret and its
   files are written into the kit's repository and committed, **Then** `mintmark verify` passes.
3. **Given** a `rotation: forbidden` secret minted through the kit, **When** the operator guide's
   "Moving a service" runbook is followed as written, **Then** every step works and `verify --base`
   reports the file as moved with its `minted_for` (F79, F80).
4. **Given** the same secret, **When** "Approving a forbidden rotation" is followed as written as
   far as CI, re-minting with `curl` in place of `mintmark mint`, **Then** every step works and
   `verify --base` passes with the approval listed (F83, F80).
5. **Given** a runbook step that is wrong when walked, **Then** the runbook is corrected in this
   milestone and issue #19 is closed.

---

### Edge Cases

- A request whose `host` is in the policy but whose `.sops.yaml` rule lists a recipient type other
  than age (PGP, KMS, a plugin): the mint fails rather than encrypting to fewer recipients (F29).
  It is a policy problem, caught at load, so the minter is not ready rather than failing per
  request.
- A host whose path matches no `.sops.yaml` rule: not ready at load (6.3); never a per-request
  surprise.
- A token store or signing key that cannot be read after start (a disk error): mints answer `503
  not_ready`, logged with the cause; the process stays up.
- `token create` and `token revoke` run while the minter serves: the minter sees the change on its
  next request, and the store is never left half written, even if two commands run at once.
- A token whose secret part is valid base64url but of the wrong length, or a token with an extra
  `_`: the same `401` as an unknown token.
- A request with a `Content-Type` carrying a `charset` parameter other than UTF-8: `415`.
- A post-quantum recipient line about 1,960 characters long in a minted file: no limit in the
  minter, the response or the verifier is shorter (F29).
- A request for 32 secrets of 128 bytes each: one response under every body and time bound this
  milestone sets, each file and receipt independent (F4).
- The minter's own signing key also listed as an operator key: refused at load, because one kind
  of key never stands in for the other (invariant 7).
- A comment of exactly 200 characters, including non-ASCII graphic characters: accepted, and
  written to the receipt byte for byte (5.2, F13).
- A request arriving while the minter is not ready: `503 not_ready` after authentication, so an
  unauthenticated caller learns only `401`.
- `signing-key show` on a data directory with no key yet: says so and generates nothing; only
  `serve` generates.

## Requirements *(mandatory)*

### Functional Requirements

**Configuration and startup (6.1 to 6.3)**

- **FR-001**: `mintmark serve` MUST read `mintmark.yaml` (default `/config/mintmark.yaml`,
  `MINTMARK_CONFIG` to override) with every key of section 6.2, parsed as strictly as the policy
  (N3). `log.level` acts now. Keys whose behaviour belongs to milestone 5 (`limits`,
  `trusted_proxies`, `tls`) MUST still be parsed and validated now, so a configuration valid in this
  milestone stays valid. The plan fixes the grammar.
- **FR-002**: Startup MUST separate fatal problems, which exit, from not-ready ones, which keep
  the process up and answer mints with `503 not_ready`, exactly as section 6.3 lists them.
- **FR-003**: The minter MUST load the policy, `.sops.yaml` and their signatures from the paths of
  section 6.1 and apply milestone 3's policy check (F62) through the same code, not a copy, plus
  F86's order and hash rules. The trusted operator keys MUST come only from the data directory
  that `operator-key add` writes (F40).
- **FR-004**: The minter MUST serve plain HTTP in this milestone, for a reverse proxy or the
  loopback address. Native TLS (`tls:` in `mintmark.yaml`, N22) arrives with reload in milestone
  5; until then a configuration with `tls:` is parsed against its grammar and refused at startup
  as not yet supported, so it is never silently served without TLS.

**The signing key (4.6)**

- **FR-005**: The minter MUST generate its signing key, when none exists, by running `ssh-keygen`,
  and sign every receipt by running `ssh-keygen -Y sign` under `mintmark/v1`; no Mintmark code
  generates, opens or reads the private key (F31, invariant 2). It MAY read the public key.
- **FR-006**: `GET /v1/signing-key` and `mintmark signing-key show` MUST return the same name,
  public key, fingerprint and `allowed_signers` line (F33). A supplied key file MUST be refused
  as fatal when readable by group or others (6.3), checked without opening it.

**Tokens (4.4)**

- **FR-007**: `mintmark token create`, `list` and `revoke` (with `--all`) MUST work on the data
  directory (`--data-dir`, default `/data`) exactly as F19 to F26 describe; there is no API for
  them (F19). `token create` MUST load the policy with the minter's own loader and checks (F41,
  F42, F62, F86) and refuse any `--hosts` entry it does not name (F22).
- **FR-008**: Token checks MUST compare the presented token's hash in constant time (N4) and give
  one response for every kind of bad token (5.4).
- **FR-009**: Revocation and new tokens MUST take effect on the next request without a restart
  (F24). The store MUST stay consistent when the admin commands run while the minter serves.
- **FR-010**: The minter MUST record each token's last use (F26) without writing the token or any
  request value.

**Minting (4.1, 5)**

- **FR-011**: `POST /v1/mint` MUST validate the request exactly as section 5.2 says, generate each
  value as F3 says, render one dotenv file per secret as F4 says, encrypt it in-process with SOPS
  to the host's recipients (F5, F28, F29, decision record 0001), compute its path (F6), sign its
  receipt (F7, F11 to F13, F65, F84), and answer as section 5.3 says, or with section 5.4's
  errors.
- **FR-012**: A request MUST be all or nothing: if any secret fails, the response holds no file.
- **FR-013**: Plaintext MUST exist only in memory for one request; the minter's own buffers and the
  data key MUST be overwritten after encryption (F8). No value may appear anywhere but inside
  the encrypted file: not in any log, error, receipt, other response field or the data
  directory (N2). The overwriting itself cannot be observed from outside the process; it is
  checked in code review rather than by a test.
- **FR-014**: `dry_run` MUST validate the request and the host's configuration and return each
  path, generating nothing (F9).
- **FR-015**: This milestone MUST route `POST /v1/mint` and `GET /v1/signing-key`; every other path
  MUST answer `404` and every other method on a routed path `405`, with no detail (5.1). The
  other endpoints of section 5.1 arrive in milestone 5.
- **FR-016**: Every response MUST carry `Cache-Control: no-store` and no server or version banner
  (N9).

**Process protections (N8)**

- **FR-017**: At startup the minter MUST make itself non-dumpable and set its core-dump limit to
  zero, before any request is read (N8).
- **FR-018**: The minter MUST run in the kit's compose setup as section 7.4's reference entry
  does: non-root, read-only root filesystem, all capabilities dropped, `no-new-privileges`, core
  limit 0, from a locally built minimal Debian slim image that holds the binary and
  `openssh-client` from Debian's packages (for FR-005). It MUST need nothing outside its configuration, policy,
  `.sops.yaml` and data directory (N7, N8). The same minter MUST also run as a plain local
  process, which the quickstart and tests use.

**Signed trust files are ordered (F86)**

- **FR-019**: The policy grammar MUST gain `serial` (a positive integer), `sops_config_sha256`
  (a lowercase hex SHA-256) and `repository` (the repository's name), all required; every reader
  MUST refuse a `.sops.yaml` whose hash does not match (F86).
- **FR-019a**: `verify --base` MUST require `--repository`, and `verify` given it, the minter
  (from `repository` in `mintmark.yaml`) and `token create` MUST refuse a policy naming another
  repository (F86).
- **FR-020**: `verify --base` MUST fail a changed policy whose `serial` is not greater than the
  base's, naming both serials (F86, F59).
- **FR-021**: The minter MUST record in its data directory the greatest `serial` it has loaded,
  with that policy's hash, and refuse a lower `serial`, or the same `serial` with different bytes
  (F86, N24).
- **FR-022**: `mintmark sign` and `mintmark rekey` MUST set `serial` to one more than the policy's
  current value and `sops_config_sha256` to `.sops.yaml`'s hash whenever they sign the policy,
  show both in their plan, and `rekey` MUST sign the policy whenever it signs `.sops.yaml` (F86,
  F75, F78). `sign` given `.sops.yaml` without the policy MUST refuse, saying they are signed
  together.
- **FR-023**: The local test kit, the operator guide's runbooks and the reference MUST be updated
  for the two new keys.

**SOPS compatibility and tests (N12)**

- **FR-024**: Tests MUST cover every N12 item this milestone delivers: each minted file decrypts
  to exactly its requested name, type and size; **SOPS compatibility** (decrypts with the pinned
  `sops` and every recipient's key to the exact bytes, and carries the same metadata fields as a
  file `sops` encrypts from the same input); post-quantum recipients; `unencrypted_suffix` and
  `encrypted_regex` rules still yield fully encrypted files; no generated value in logs or
  responses at every log level on every path; each validation rule rejects its counterexamples,
  with the request parser fuzzed; the minter rejects a policy or `.sops.yaml` unsigned, signed by
  an untrusted key, under the wrong namespace or edited after signing; and a minter with no
  operator key or no valid policy stays up and reports not ready.
- **FR-025**: Tests MUST show that the minter never opens an age private key or its signing
  private key itself, and holds no age private key at all (N1, invariants 1 and 2).
- **FR-026**: Each acceptance scenario above MUST have at least one automated test, named with the
  requirement it covers.

**Local test kit and runbooks (section 14, issue #19)**

- **FR-027**: The local test kit MUST start the minter, as User Story 6 describes, using only the
  real path: tokens from `token create`, the operator key from `operator-key add`, signatures
  from `mintmark sign`. It makes no minted file or receipt itself.
- **FR-028**: The milestone's `quickstart.md` MUST include minting with `curl` against the kit and
  the walk-through of the "Moving a service" and "Approving a forbidden rotation" runbooks; the
  operator guide MUST gain runbooks for issuing, rotating and revoking tokens, the emergency stop
  (F24) and replacing the minter's signing key (F34), each command's `--help` naming its runbook
  (F80).

### Key Entities

- **Operational configuration** (`mintmark.yaml`): the minter's name, listen address, and the
  settings milestone 5 acts on. Unsigned (F38).
- **Token**: a bearer credential `mmk_<id>_<secret>` stored only as a hash, with id, unique name,
  permitted hosts, created, expires, last used and revoked (F19 to F26).
- **Token store**: the tokens in the data directory, shared by the running minter and the admin
  commands.
- **Signing key**: the minter's Ed25519 SSH key in the data directory or supplied, used only
  through `ssh-keygen` (F31 to F34).
- **Policy serial record**: the greatest policy `serial` the minter has loaded, with its hash
  (F86, N24).
- **Mint request and response**: sections 5.2 and 5.3.
- **Minted file and receipt**: as milestone 2 fixed them (F4, F11, F65).

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: An authorised `curl` against the local test kit mints a file that `mintmark verify`
  accepts, and that the pinned `sops` decrypts with every recipient's key (section 14).
- **SC-002**: Every counterexample in the acceptance scenarios is refused and every legitimate
  case accepted: 100%, with no switch that weakens a check (section 14, "No shortcuts").
- **SC-003**: Across all tests, no generated value appears in any log, error, response outside
  the encrypted file, or file in the data directory, at every log level.
- **SC-004**: A mint of one secret completes in under 1 second, and of 32 secrets in under 5
  seconds, on a developer laptop; the minter starts in under 1 second and idles under 50 MB of
  memory (N23).
- **SC-005**: A revocation, including the emergency stop, takes effect on the very next request.
- **SC-006**: Someone new, starting from the README, sets up the kit, mints a secret, verifies it
  and walks both runbooks of issue #19 in under one hour.
- **SC-007**: Every startup failure and every refused request names its cause (the log for
  startup, the response detail for requests) without echoing a submitted value.

## Assumptions

- **Milestone 5 brings** rate limits, timeouts and concurrency caps beyond the fixed body limit
  (N5, N6), native TLS with certificate reload (N22), `/healthz` and `/readyz` and `mintmark healthcheck` (7.2), the full audit log (7.3,
  N18 to N20), configuration reload (F30), API discovery (`GET /v1/hosts`, `/v1/types`,
  `/v1/openapi.json`, 4.7) and reporting the loaded trust files (F82). Until then the policy is
  loaded at startup only, the not-ready state shows as `503 not_ready` on mints and in the log,
  and the server uses fixed, conservative read and write timeouts so it is never unbounded.
- **Milestone 6 brings** `mintmark mint`, `render`, `trust add` and the secrets index. Until then
  a requester writes the response's files by hand (or with `curl` and `jq`), and the secrets
  index is not updated by minting.
- **Milestone 7 brings** the published, signed image. This milestone's image is built locally,
  for the kit's compose file only.
- **The signing key is used through `ssh-keygen`**, which must therefore be present wherever the
  minter runs, the container image included (FR-005, invariant 2).
- **Policy files made by milestone 3** carry none of the F86 keys. Nothing was deployed, so they
  are not migrated and there is no upgrade path: they fail to parse, naming the missing key.
- Tokens stay in this feature spec; the task list will show whether to split them out (section
  14 allows it, as long as they land before minting is usable).
- Versions stay at those pinned: SOPS 3.13.3, age 1.4.0, Go as in `go.mod`.
