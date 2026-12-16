# Research: the mint client and the deploy step

Decisions taken while planning milestone 6, each with its reason and what else was weighed.
Numbered R1, R2, ... and referred to from the plan, the contracts and the tasks.

## R1. Outbound HTTP lives in one new package, `internal/client`

- **Decision**: a new package `internal/client` holds every outbound HTTP call: the mint client
  (`POST /v1/mint`, `GET /v1/hosts`, `GET /v1/types`), `trust add` (`GET /v1/signing-key`) and the
  readiness fetch that `minter-status` and `rekey --server` use, moved there from
  `internal/serve/status_client.go`. `archtest` allows `net/http` in `internal/serve` (the server
  and `mintmark healthcheck`) and `internal/client`, and adds two rules: `internal/serve` never
  imports `internal/client` (the minter makes no outbound call, N7), and the `render` and ledger
  code imports neither (a deploy needs no network, F15).
- **Rationale**: milestone 5 kept `net/http` in `internal/serve` so network code sat in one place
  reviewers can see. Putting an agent-facing client inside the server's package would blur the
  one rule that matters, "the minter makes no outbound connection". Two confined packages, with
  the direction between them tested, keep both promises visible.
- **Alternatives**: client code inside `internal/serve` (keeps the archtest list unchanged but
  mixes the minter with its callers); no confinement at all (loses the check).

## R2. Proxies and a custom CA bundle

- **Decision**: the mint client and `trust add` honour `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`
  (Go's `ProxyFromEnvironment`). A custom CA comes from `--ca-file` or `MINTMARK_CA_FILE`, added to
  the system's trusted certificates; `SSL_CERT_FILE` keeps working on Linux as Go reads it. The
  status commands keep milestone 5's no-proxy rule (they are run on the minter's own network) and
  gain `--ca-file` too. Redirects are refused by every client, as `minter-status` already does.
- **Rationale**: F50 asks for proxies and a custom CA because agent sandboxes sit behind
  intercepting proxies. On macOS and Windows Go uses the platform verifier and ignores
  `SSL_CERT_FILE`, so a flag and a variable are the portable way.
- **Alternatives**: `SSL_CERT_FILE` only (fails off Linux); replacing the system roots with the
  file (breaks the public minter behind Cloudflare when the bundle holds only a private CA).

## R3. One plain-HTTP rule for every client (#31)

- **Decision**: one helper in `internal/client` decides whether a server address is allowed:
  `https://` always; `http://` to `localhost`, `127.0.0.1` or `::1`; any other `http://` only with
  `--allow-http` or `MINTMARK_ALLOW_HTTP=1` (exactly `1`; any other value is an error naming the
  variable), printing the one-line warning on every call. `mint`, `trust add`, `minter-status` and
  `rekey --server` all use it.
- **Rationale**: issue #31: one rule to learn. Refusing values other than `1` follows "reject,
  never repair" (a typo like `true` should not silently mean "off").

## R4. The client's response checks reuse `verify`'s single-file checks

- **Decision**: `internal/verify` gains an entry point that checks a set of in-memory files (secret
  file plus receipt) as if they stood at their target paths: checks 1 to 6 and 10, with check 4
  against the checkout's own `.sops.yaml` (the client does not check its signature: CI and the host
  do). The receipt signature (check 2) runs only when an `allowed_signers` file is available
  (`--allowed-signers`, else `.mintmark/allowed_signers` in the checkout); without one, the summary
  says "receipt signatures not checked". It also checks each receipt's `name`, `service`,
  `minted_for` and `rotation` against the request, and every path against F51's rules after
  resolving symlinks in the existing part of the path.
- **Rationale**: F51 says "the same checks `mintmark verify` applies to a single file": the one
  implementation keeps them from drifting. Checking recipients locally turns the "minter has not
  loaded the new `.sops.yaml`" case (F82) into a clear client error instead of a CI failure.
- **Alternatives**: a smaller client-only check list (drifts from `verify`).

## R5. Writing all or nothing, as far as a filesystem allows

- **Decision**: the client writes every file to a temporary name in its target folder
  (`.<name>.mintmark-tmp-<random>`), syncs it, and only when every file is written and every check
  has passed renames them into place, receipts before secret files' pairs complete, then the
  index last. A failure before the first rename removes the temporary files. Leftover temporary
  files from a crash are removed by the next `mint` in that folder, and `verify` ignores nothing:
  a leftover is not a SOPS file it recognises, and a half-renamed set fails check 1 (pairing) or
  check 11 (index), so it cannot be committed by accident. The spec's edge case is worded to
  match.
- **Rationale**: several renames cannot be made atomic together without a journal; a journal
  would be a new file format for a crash window of microseconds, and `verify` already catches
  the result.
- **Alternatives**: a journal file and recovery on next run (more format, little gain); writing
  in place (a crash leaves a truncated file).

## R6. Where the secrets index lives, and how commands find it

- **Decision**: a file's index is `mintmark.index` in the **nearest ancestor folder that holds
  one**. When none exists, `mintmark mint` creates it in the folder the path template puts a
  host's services in: the template's folder before the `{service}` segment, or, where `{service}`
  comes before `{host}`, the folder ending at the `{host}` segment. The client reads the template
  from `GET /v1/hosts`, which it already calls only in that case. `move`, `edit` and `rekey`
  update the index of every file they touch; `mintmark index <folder>...` rewrites the named
  indexes, creating them, and `mintmark index` with no argument rewrites every index in the
  repository. Check 11 fails on an index inside another index's folder (nesting), so a file has
  exactly one index.
- **Index lines**: path relative to the index's folder, one space, content hash (F65 for dotenv,
  whole-file SHA-256 otherwise), sorted bytewise by path, LF, no header, no blank line; an empty
  folder gives an empty file. Every secret file under the folder is listed: minted, sealed and
  hand-written, of any format.
- **Rationale**: "nearest ancestor" needs no layout flag, as `verify` needs none, and works for
  repositories that place indexes by hand. Nesting is refused so ownership is never ambiguous.

## R7. `render` runs `verify` in host mode, through Git

- **Decision**: `render` calls `internal/verify` directly, with the pinned
  `/etc/mintmark/allowed_signers` and `/etc/mintmark/operator_signers` (flags `--allowed-signers`
  and `--operator-signers` override, for the test kit and tests), no `--base`, and the repository
  read as `verify` reads it: through `git` (tracked and untracked, not ignored). It runs checks
  1 to 6 and 8 to 11 on every secret file under `--dir`, plus the parse and signature of every
  approval it may use and of every deletion approval in the repository. It returns the parsed
  receipts and seals so the ledger step needs no second read.
- **Rationale**: F71 is "every verify check that needs no history"; reusing the code is the only
  way to keep the boundary and CI in step. Git on the host is already there: Komodo's Periphery
  clones the repository with it, and a hand deploy pulled with it. Reading through Git keeps a
  rendered `.env` (ignored) out of the checks, as F14 requires.
- **Alternatives**: walking the folder without Git (would read ignored files, and differ from
  CI); a separate host checker (two implementations of the boundary).

## R8. The ledger file and its lock

- **Decision**: JSON, `{"version":1,"entries":[...],"accepted_by_hand":[...]}`, entries sorted
  by identity, parsed strictly (unknown field, duplicate identity or bad value fails closed),
  written atomically (temporary file, `fsync`, rename, `fsync` of the folder), mode 0600. The lock
  is an exclusive `flock` on `ledger.json.lock` beside it (`golang.org/x/sys/unix`, already a
  direct dependency), tried without blocking every 200 ms up to `--lock-timeout` (default 60 s),
  so the wait is bounded and the message can name the lock file; the kernel releases it when the
  holder dies. Details in [data-model.md](data-model.md) and
  [contracts/ledger-format.md](contracts/ledger-format.md).
- **Rationale**: JSON is what the token store already uses; strict parsing follows principle
  III; `flock` is the mainstream Linux advisory lock and needs no cleanup after a crash.
- **Alternatives**: SQLite (a dependency for a file of a few hundred lines); a lock file created
  with `O_EXCL` (stale after a crash).

## R9. Ledger identity and rules (#26)

- **Decision**: a minted secret (receipt or minted-file seal) is known by its variable name on the
  host; the entry records `minted_for`, `service`, path, content hash, rotation and `minted_at`.
  A sealed hand-written file is known by its repository path, with `sealed_at`. Before
  decrypting, for each secret in scope: same content → pass; new identity → pass (recorded);
  forbidden entry and the new receipt says `allowed` → refused, whatever approvals exist;
  different content on a forbidden entry → needs an approval; any secret whose `minted_at` or
  `sealed_at` is earlier than the entry's → rollback, needs an approval. An approval matches when
  it sits beside the new file (`<file>.accept`), verifies against the pinned operator keys, names
  the entry's identity (for a minted secret, the entry's recorded `minted_for` and the name; for
  a sealed file, its path), with `from_sha256` the entry's hash and `to_sha256` the new hash. A
  pending `ledger accept` for the identity and the new hash passes it the same way, once.
- **Added in the build (phase 4 review I1, phase 5 review I1)**: the rollback test compares with
  the entry's `newest_signed_at`, the newest `signed_at` ever deployed for the identity, not only
  the current one, so a value rolled away from cannot return unasked; a secret strictly older than
  it is a rollback (the same second passes, as in CI's J1 rule). Same content whose receipt turns
  forbidden into allowed is refused like a new value. A sealed dotenv file defining a name that a
  forbidden minted entry still holds (present or absent, not retired), while that minted secret
  is not deployed in the same render, is refused (`forbidden-name`): otherwise deleting the
  minted file and moving the name into a hand-written one would replace the value unasked. A
  forbidden-to-allowed refusal passes by hand only: no signed approval passes it (US3 AC3).
- **Rationale**: issue #26: names are unique per host (check 9), so the name is a stable identity
  across a move and a re-mint, where `minted_for` is not. Using the entry's own `minted_for` for
  the approval match keeps F83's approval format unchanged.

## R10. Deletion approvals, which retire a name (#27, #12)

- **Decision**: a new signed file kind, namespace and first line **`mintmark-delete/v1`**, at
  **`.mintmark/deleted/<minted_for>/<NAME>.delete`**, fields `minted_for`, `name`, `service`,
  `deleted_sha256`, `reason`, `accepted_by`, `accepted_at`. `mintmark accept <path>` on a file that
  the base holds and the change deletes writes one; its plan shows the secret, its rotation, and,
  for a forbidden one, "the data it protects becomes unreadable". `verify --base` refuses a deleted
  forbidden secret without a matching deletion approval added or present in the change and signed
  by a base operator key; it lists approved deletions first with their reasons. Every `.delete`
  in the repository must parse and verify (check 1 applies to it as to approvals), wherever it
  is. On a host, `render` marks a ledger entry retired when a deletion approval names the entry's
  `minted_for` and name, its `deleted_sha256` equals the entry's hash, and no secret of that name
  is present; a retired entry no longer constrains the name. An approval that matches nothing is
  inert. Deleting approvals later changes nothing already recorded.
- **Rationale**: a new namespace keeps `mintmark-accept/v1` frozen (F61) and makes a deletion
  approval impossible to mistake for a rotation approval. A path derived from the identity puts
  them in one tidy folder (the operator's clarification), makes duplicates impossible, and lets
  a reviewer see at a glance what was retired. `service` is recorded for the reader only.
- **Alternatives**: a third identity form of `mintmark-accept/v1` (changes a frozen format); a
  path derived from the deleted file's path (scatters them through host folders).

## R11. The minted-file seal (#28)

- **Decision**: a new seal kind, first line and namespace **`mintmark-seal-minted/v1`**, written
  as `<file>.seal` in place of `<file>.mint` (so check 1's "exactly one of a receipt or a seal"
  holds). Fields: `content_sha256`, `name`, `service`, `minted_for`, `rotation`, `minted_at`,
  `minted_by` (all copied from the receipt), `receipt_sha256` (SHA-256 of the replaced `.mint`
  file's bytes), `sealed_by`, `sealed_at`. Made by `mintmark seal --minted <file>`, which requires
  the receipt to be present and to parse (its signature need not verify: that is the point), shows
  the file's content hash, the receipt's, and the receipt's details, and writes only when the
  operator confirms with `--confirm-sha256 <hash>` matching, or answers yes on a terminal.
  `verify` treats it as a minted secret for checks 6, 7 and 9 and the summary; with `--base`, a
  base receipt replaced at the same path by a minted-file seal with equal identity, rotation and
  content, signed by a base operator key, is reported "vouched for by the operator". `sign`, `move`
  and `rekey` handle it as they handle seals.
- **Rationale**: the operator's clarification (A): keep host, name and "never rotate". Copying
  `minted_at` keeps the ledger's rollback order unbroken. `receipt_sha256` ties the seal to the
  exact receipt it replaces, for the reader and for git history.
- **Alternatives**: `mintmark-seal/v2` (a "version" of seals that changes their meaning, not
  their layout); keeping the `.mint` beside the seal (breaks check 1).

## R12. Decrypting with `sops` and writing the `.env`

- **Decision**: `render` runs `sops decrypt --input-type dotenv --output-type dotenv
  --filename-override=<file>` once per file, giving it the bytes verify checked on standard input
  (so a file changed on disk after verify never reaches the `.env`, and the path is never a bare
  argument; phase 5 review M1, L3), with the environment passed through (so `SOPS_AGE_KEY_FILE` reaches it) and no
  arguments naming a key. Output is parsed with the same strict dotenv rules as check 5 and must
  hold exactly the names the receipt or seal names. The `.env` is the files' lines, in order of
  file path then as in each file, LF, written to a temporary file in `--out`'s folder (mode 0600),
  synced and renamed. Plaintext buffers are cleared after use (best effort, as the minter's).
  `sops`'s standard error is shown only after a check that it contains no line of any plaintext
  read so far in this run, and is cut at 2 KiB; otherwise a fixed message replaces it. Files are
  decrypted one at a time.
- **Measured (2026-12-15, `sops` 3.13.3, a 4-core container)**: twenty decrypts of a one-variable
  file encrypted to a post-quantum recipient took 0.40 s in all, about 20 ms each, so eighty files
  take under 2 s one at a time (SC-005's target is 15 s). Neither batching nor parallel runs is
  needed; a test records the figure for a host of eighty files.
- **Rationale**: invariant 2 (no Mintmark code handles a private key); one call per file keeps
  each error tied to its file.

## R13. `trust add`

- **Decision**: fetches `GET /v1/signing-key`, parses it strictly (exact fields, the
  `allowed_signers` line equal to what the name and key give), prints the name and fingerprint,
  and appends the line only when `--fingerprint` equals the fingerprint exactly, or the operator
  types `yes` on a terminal. Without either, it refuses (F55: nothing waits for input except on a
  terminal). It refuses a key already present, a name already used by another key, or an
  `--out` it cannot write; it writes atomically, keeping the file's mode (0644 for a new one).
- **Rationale**: F58's trust on first use, made safe to script.

## R14. The local test kit's loop

- **Decision**: `examples/local/loop.sh` (called by `setup.sh --loop`) makes a throwaway host age
  key and pinned key files under the kit's folder, mints with `mintmark mint` against the kit's
  minter, runs `verify`, runs `render --init-ledger` with the kit's pinned files and ledger, and
  runs `docker compose up` on a demo service (busybox pinned by digest) that prints "present" for
  each expected variable and never a value. Without Docker it stops after `render` and says so.
  CI's `image` job runs the whole loop. A Go test runs the loop up to `render`.
- **Rationale**: the milestone's "done when", runnable on any workstation.

## R15. Idle memory (#33)

- **Decision**: the performance test asserts the minter's working memory (`RssAnon`) under 25 MB
  and its total (`VmRSS`) under 80 MB, logging both and the code figure (`RssFile`). Phase 1
  measures with the new code linked in and the plan's limits are adjusted to the measurement with
  a margin if needed; each phase's report gives the figure.
- **Rationale**: the operator's answer: the total may grow with libraries, the build does not
  stop, figures are reported. Working memory (about 14 MB today) is what the minter controls.
