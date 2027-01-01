# Changelog

Notable changes to Mintmark, the software. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions:
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] - 2027-01-01

Upgrade CI, every deploy host and the minter as usual: existing keys and files keep working. A **new** minter now makes a key that Mintmark before 1.2.0 refuses, so upgrade CI and hosts before setting one up or replacing a minter's key.

### Added

- Post-quantum signing keys: `ssh-mldsa44-ed25519` is accepted for the minter and the operator, beside every type accepted before.
- `signing_key_type` in `mintmark.yaml`: the type of key a minter makes, `mldsa44-ed25519` or `ed25519`.
- `move` says what the old host's key can still open, for sealed files.

### Changed

- A minter with no signing key makes an `ssh-mldsa44-ed25519` one. An existing key is kept.
- `rekey` says how to shut out a removed recipient, with the commands to paste, and only when one was removed.
- The minter's image has OpenSSH 10.6, from Debian's backports. Outside the image, making the new key type needs OpenSSH 10.6 or later.

## [1.1.0] - 2026-12-25

A drop-in update: no file format changes, and `verify` and `render` accept everything 1.0.0 did.

### Added

- `seal` and `edit` list what stays readable in a YAML, JSON or INI file: keys ending `_unencrypted`, SOPS's own convention, and comments that are not encrypted.
- Releases carry GitHub build provenance for every file and the image, so `gh attestation verify` checks a download without cosign.

### Changed

- `seal` and `edit` refuse a YAML, JSON or INI file with a readable value under any other key, which `sops` could not decrypt.
- A seal, signature, approval or secrets index that is rewritten keeps its mode, so a checkout shared through a group stays writable.

### Fixed

- `edit`, and every command that rewrites a seal, works in a checkout shared through a group when a colleague owns the file.
- `edit` checks that it can write the file and its seal before it opens the editor, instead of losing the edit or leaving a changed file unsealed.
- The documents no longer say that every value in a sealed YAML, JSON or INI file is encrypted, and say that `render` neither delivers such a file nor records it in the ledger.

## [1.0.0] - 2026-12-23

The first stable release, after a first real deployment. Commands, the API and file formats now
follow Semantic Versioning.

### Added

- `mintmark ledger init` starts a deploy host's ledger as a step of its own, before the first render. `render --init-ledger` still works.

### Changed

- `trust add-operator` and `trust add` make `.mintmark/` at the top of a repository when it is missing, and for any other missing folder say how to make it.
- `verify`, and the check that ends `edit` and `seal`, run before the first minter exists: with operator signers, no `.mintmark/allowed_signers` and no receipts, they check the seals and say so. With `--base`, or with any receipt, the file is still required.
- The GitHub Action checks releases with cosign 3.1.7.
- The guides are corrected from the first real deployment: First setup's order, a policy to copy, one Komodo stack per host, a minter deployed from Git, and hosts that cannot reach the minter.

## [0.1.4] - 2026-12-23

### Fixed

- A hand-written value may hold a `$`, as every Argon2 or bcrypt password hash does: `render` writes it in single quotes, so Docker Compose passes it on unchanged, and `edit` seals it. Still refused: `$$` and `${`, whose meaning would be ambiguous, and a `$` in a value that also holds a single quote or ends with a backslash. Update every deploy host before sealing such a value: an older `render` refuses it.

## [0.1.3] - 2026-12-22

### Security

- The minter's image is built on the current Debian 13.8 base image, which fixes five High vulnerabilities in its Debian packages (glibc, OpenSSL, zstd, shadow). The binaries' code is unchanged.

## [0.1.2] - 2026-12-21

### Fixed

- `mintmark move` refuses a move that would put two files on one path (one was lost, and `verify` passed), and never overwrites a file that appears at a destination while it runs.
- The host ledger accepts any clean repository path, so a sealed file with a space, a parenthesis or an accent in its name no longer stops every later deploy on the host. A ledger already stopped by one works again without repair.
- `render` and `ledger accept` no longer save a ledger they could not read back, such as one over 8 MiB: they fail and keep the previous one. The token store, its usage record and the secrets index are checked the same way.
- `mintmark accept` can approve a change to any such file too; approvals had the same narrow path rule.
- `render` refuses, with exit 2, when it finds nothing for a service or folder the host has never deployed (a misspelled `--service` replaced the app's `.env` with an empty one). Removing a service's last secret still deploys.
- `render` says truthfully what was saved when only the `.env` could not be written, and what to do; its help and `docs/how-it-works.md` had the two writes in the wrong order.
- `mintmark move`, interrupted after its last source is gone, names the commands that finish it instead of `move` again, which cannot.
- Commands that messages suggest (`accept`, `ledger accept`, `edit`, `seal`, `index`) are quoted for a shell where a path needs it.

### Added

- `render` prints a note when only `--include` files were written and no minted file belongs to `--service`.
- `render --json`: `notes` and `ledger_saved`.

## [0.1.1] - 2026-12-17

The first release, a private pre-release for trial. (The `v0.1.0` tag exists but was never
released: the release workflow stopped before building anything, and a version is not reused.)

### Fixed

- The release workflow's first check no longer runs `git fetch`, which a private repository
  refused without credentials, so `v0.1.0` stopped before building.

### Added

- The `mintmark/v1` receipt format: a signed record of who minted a secret file, for which host, and what it contains. Receipts name the requesting token by its name and its id (`requester`, `requester_id`).
- `mintmark verify`: checks every secret file in a repository against its signed receipt.
- `mintmark verify --base <ref>`: CI mode. Reads trust files from the base, refuses changes to them, and refuses new content for a `rotation: forbidden` secret.
- `mintmark verify --base` prints a summary of added, rotated, re-keyed, moved and deleted secrets; `--json` gives the verdict and summary as one object.
- The operator-signed policy (`.mintmark/policy.yaml`) and `mintmark policy check`, which checks it against `.sops.yaml` and its signatures.
- `mintmark sign`: signs the policy and `.sops.yaml` with the operator key after `policy check` passes, and re-signs seals (`--all-seals`) and approvals (`--all-approvals`), keeping their signed times; it refuses to sign when the new key's entry would not accept the new signature.
- `mintmark operator-key add|list|remove`: the operator keys a minter's data directory trusts.
- `mintmark trust add-operator`: adds an operator key to a host's pinned file or the repository's `.mintmark/operator_signers`.
- The `mintmark-seal/v1` seal and `mintmark seal` (`--all`): the operator vouches for hand-written secret files of any SOPS format.
- The `mintmark-accept/v1` approval and `mintmark accept`: the operator approves one deliberate change to a `rotation: forbidden` secret, or a rollback.
- `mintmark edit`, `mintmark rekey` and `mintmark move`: edit a hand-written secret and seal it again, re-key after a `.sops.yaml` change, and move a service's secrets to another host; each safe to run again.
- `mintmark verify` checks seals, approvals and the operator's signatures on `.sops.yaml` and the policy (check 8), with `--operator-signers` and `--policy`.
- `mintmark verify --base` accepts a change to `.sops.yaml` or the policy signed by an operator key from the base, and passes an approved forbidden change.
- `mintmark verify --base` lists, prominently, any `.sops.yaml` or policy change it accepted because an operator key from the base signed it; JSON gains `trust_changes`.
- `mintmark verify --signed-by <fingerprint>`: lists what an operator key signed, before it is retired.
- The local test kit, `examples/local/setup.sh`, and the operator guide, `docs/operator-guide.md`.
- The policy requires `serial`, `sops_config_sha256` and `repository`: `.sops.yaml` must match the hash the policy names, and `verify --base` refuses a changed policy whose serial is not greater than the base's, so an older signed pair cannot be restored from history.
- `mintmark sign` and `mintmark rekey` set the policy's `serial` and `sops_config_sha256` whenever they sign it; `sign` refuses `.sops.yaml` without the policy.
- `mintmark verify --repository <owner/name>`, required with `--base`: refuses a policy signed for another repository. CI passes `"$GITHUB_REPOSITORY"`.
- `mintmark.yaml` requires `repository`, the repository whose signed policy the minter serves.
- `mintmark serve`: the minter. It checks its configuration, data directory and signing key at startup (generating the key on first start), makes itself non-dumpable with no core files, and stays up but not ready, logging why, until it has an operator key and a validly signed policy and `.sops.yaml` with a serial no lower than the last it loaded. It answers `GET /v1/signing-key` and `POST /v1/mint`.
- `mintmark token create|list|rotate|revoke`: API tokens, kept only as hashes in the data directory, each with a 22-character id that never repeats. `create` refuses hosts not in the signed policy; a name is held by one token at a time; `rotate` replaces a token under the same name in one step; `revoke --all` is the emergency stop.
- The local test kit gains a minter: `minter.sh` runs it as a local process with a token for every host, and `container.sh` runs it from the locally built image under `docker compose`, hardened as in production.
- A `Dockerfile` for the minter's image: Debian slim pinned by digest with `ssh-keygen`, running as user 65532 with no setuid files, read-only, with `mintmark` on `PATH` so `docker exec mintmark mintmark ...` works.
- A refused mint gets a JSON error with a stable code and a detail naming the field and rule, never the submitted value (`400`, `401`, `403`, `413`, `415`, `500`, `503`); an unknown path or method gets an empty `404` or `405`; every response is `Cache-Control: no-store`.
- `mintmark serve` authenticates `POST /v1/mint` with a token, the same `401` for every failure, rereads the token store on each request so a revocation applies at once, and records each token's last use.
- `mintmark serve` mints: `POST /v1/mint` generates each secret, encrypts it to the host's recipients from the signed policy, and returns one SOPS file and signed receipt per secret, all or nothing; `dry_run` validates without minting. Each request is logged as one `mint` line with no values.
- The minter encrypts a host's files only to the recipients the policy check approved for that host: a request whose service or name gives a path other recipients is refused with `403 host_not_permitted`. It checks each receipt signature against its loaded key before returning it.
- `mintmark verify` (check 4) refuses a secret file anywhere under a host's directory whose recipients are not that host's in the signed policy; `mintmark policy check` warns about a `.sops.yaml` rule that catches another host's paths or is not anchored at `^`.
- `mintmark verify --base` treats a secret that replaces one deleted in the same change (a re-mint after a move, at the moved path; or a forbidden secret minted again with the same name under another host or service) as a rotation of it, so a `rotation: forbidden` one needs an approval; `mintmark accept` finds it by the same rule and says what is replaced.
- `mintmark verify --base` and `mintmark accept` refuse a forbidden secret's new content whose receipt says `rotation: allowed`, even with an approval.
- `mintmark verify --base` refuses any secret whose new receipt was minted before the one it replaces (a value put back from history) unless a `mintmark accept` approval for that rollback is committed with it.
- `mintmark signing-key show`: prints the minter's name, public key, fingerprint and `allowed_signers` line from the public key.
- `mintmark` with no command prints the commands and starts nothing.
- `mintmark serve` reloads `mintmark.yaml`, the signed policy, `.sops.yaml` and the operator keys without a restart: it checks their contents every 30 seconds and at once on `SIGHUP`, applies a valid change whole (`config_reload`), keeps the last valid state on a bad one (`policy_rejected`), and asks for a restart to change `name`, `repository`, `listen` or `signing_key_file`, or to turn `tls` on or off. A minter that was not ready becomes ready once a valid set loads. A bad reload keeps the last valid policy only while the operator keys still trust its signers: removing or expiring that key makes the running minter drop it and go not ready.
- `mintmark.yaml` refuses a `trusted_proxies` range wider than /8 for IPv4 or /16 for IPv6.
- `mintmark serve` keeps an audit record in its data directory: every request made with a valid token and every reload goes to `audit.jsonl`, never rotated, with a warning once a day past 100 MB; requests refused before a valid token go to `attempts.jsonl` instead, rotated at 10 MiB with five older files kept, and past `auth_failures_per_ip_per_minute` an address's attempts are summarised once a minute. The `401` refusals are no longer `mint` log lines.
- `mintmark token create|rotate|revoke` and `mintmark operator-key add|remove` append their own event to the data directory's `audit.jsonl`; a running minter logs the same change at its next check.
- Audit events reach stdout at every `log.level`; across all addresses at most 600 per-address attempt lines are written a minute, the rest are summarised; a line cut short by a failed write no longer joins the next one.
- When `mintmark serve` cannot write `audit.jsonl` it keeps minting and remembers the failure until a write succeeds; `/readyz` reports it as the warning `audit_write_failing`.
- `mintmark serve` enforces `limits`: past `per_token_per_minute` or `global_per_minute` a token gets `429 rate_limited` with `Retry-After`; an address past `auth_failures_per_ip_per_minute` (IPv6 counted per /64) gets `429` before any token it presents is checked. New limits apply at the next request after a reload. An address is blocked only by its own failures; past the 10,000 addresses the minter tracks, further addresses are not limited per address. A token's rate-limit refusals past its first `per_token_per_minute` in a minute are counted into one `mint_rate_limited_summary` audit event per token per minute.
- `mintmark serve` caps requests in progress at 32 (`429` at once past it) and open connections at 256, and its write timeout is now 50 s, so a mint that completes always gets its response.
- `trusted_proxies` now acts: from a listed proxy the client is the rightmost `X-Forwarded-For` address not itself a proxy, and a malformed `X-Forwarded-For` or an `X-Forwarded-Proto` other than `http`/`https` is refused with `400`. The mint line gains `scheme` behind a proxy.
- `mintmark serve` answers `GET /healthz` (`200 ok` while serving) and `GET /readyz` (each check, the loaded policy's serial, hashes and signers, the audit file's size, and `warnings`: `audit_file_large`, `audit_write_failing`); neither takes a request slot or counts against a limit.
- New `mintmark healthcheck`: asks the local minter's `/readyz` and exits 0 when ready, 1 when not; the image declares it as its `HEALTHCHECK`.
- `mintmark serve` serves native TLS with `tls: { cert_file, key_file }`: HTTPS only, Go's default versions and ciphers, a key readable by group or others refused unopened. A renewed pair is picked up at the next check or `SIGHUP` without a restart (`tls_reloaded`); a broken one, or one not valid yet or expired, is refused, keeping the serving pair (`tls_reload_refused`). The certificate's subject, fingerprint and expiry are logged (`tls_loaded`) and shown in `/readyz`, with the warning `tls_certificate_expiring` within 14 days of expiry, also logged daily. `mintmark healthcheck` speaks TLS, trusting exactly the configured certificate and failing once it has expired, and prints `ready`, `not ready: <failing checks>` or `unreachable: <cause>`.
- `mintmark serve` answers `GET /v1/hosts` (the token's hosts that the loaded policy names, each with its path template, and the loaded policy's and `.sops.yaml`'s serial, hash and signer) and `GET /v1/types` (the secret types, their parameter bounds and output), both with a token, and `GET /v1/openapi.json`, an OpenAPI 3.1 description of the API, without one.
- New `mintmark minter-status --server <url>`: compares the trust files the minter has loaded (from `/readyz`) with the local policy and `.sops.yaml`, naming each that differs; https only, plain http only to loopback or with `--allow-http`, which then warns on every call; it follows no redirect and refuses an answer holding control characters.
- `mintmark minter-status` and `rekey --server` honour `MINTMARK_ALLOW_HTTP=1` as `--allow-http` (any other value is refused), and take `--ca-file` (or `MINTMARK_CA_FILE`) to trust a private CA.
- New `mintmark trust add --server <url> --out <file>`: pins a minter's signing key on a deploy host, fetched from `/v1/signing-key` and checked strictly; appends the minter's `allowed_signers` line only when `--fingerprint` matches or the operator answers yes on a terminal; does nothing (exit 0) when the same line is already there, refuses the key in another line or a name another key uses, keeps the file's owner and group, refuses a symbolic link and a file changed while it waited; `--dry-run`, `--ca-file`, `--allow-http` (or `MINTMARK_ALLOW_HTTP=1`).
- `mintmark mint`, the agent's client: asks the minter for secrets for a host and service, checks the answer (paths inside the checkout, receipts saying what was asked, signatures when `allowed_signers` is known, verify's single-file checks), writes the files all or nothing and updates or creates the secrets index; `--replace`, `--dry-run`, `--json`, `--list-hosts`, `--list-types`; token from `MINTMARK_TOKEN` or `--token-file`, or none; exit codes 0 to 5 (5: files written but a rename or the index failed, listed). It refuses a receipt that is not from this answer (another request id, or minted more than 15 minutes from the local clock), so an old file cannot be replayed as a new mint; `--dry-run` marks what it would replace.
- New `mintmark render --dir <folder> --out <file>`, the deploy step on a host: takes the host ledger's lock, re-runs verify's history-free checks against the keys pinned on the host (never the repository's), decrypts the dotenv secret files in scope with `sops` (exactly the bytes it verified, given on standard input), records each secret in the host ledger (`/var/lib/mintmark/ledger.json`), then writes one `.env` atomically, mode 0600; an `--out` inside the checkout must be ignored by Git, and so must the temporary file beside it (`*.mintmark-tmp-*`); `--service` with `--include`, `--init-ledger` for a new host (it creates the ledger's folder), `--lock-timeout`, `--json`. Encrypted files of other formats are verified, not decrypted; a name in two files, a failed check or a `sops` failure writes nothing.
- The host ledger's rules in `render`: a `rotation: forbidden` secret with new content, any secret older than the newest this host has deployed for it (a rollback), a forbidden secret whose receipt now says `allowed`, or a hand-written file taking a forbidden secret's name is refused, naming both content hashes and the ways through; a matching signed approval beside the file passes it as "rotated (approved)". The ledger gains `newest_signed_at`.
- New `mintmark ledger accept` (break glass on a host: accepts exactly the refused change, from what the ledger holds to the new content, once, after showing it and asking; `--service`/`--include` as render) and `mintmark ledger show` (`--json`).
- New deletion approval `mintmark-delete/v1` at `.mintmark/deleted/<host>/<NAME>.delete`: `mintmark accept <deleted file>` writes one for a deleted `rotation: forbidden` secret (an allowed one needs none), `mintmark sign` re-signs them, and operator keys' `allowed_signers` entries gain the namespace `mintmark-delete/v1`.
- `mintmark verify --base` refuses a deleted `rotation: forbidden` secret unless a matching deletion approval signed by a base operator key is in the change, and lists approved deletions first; a `.delete` that matches nothing is inert.
- `verify --base`, `accept` and `seal --minted` refuse a base named by a short name that more than one ref answers to, such as a tag `main` beside the branch `main`; name it in full (`refs/heads/main`, `refs/remotes/origin/main`). Git itself judges the ambiguity, and a short name must be a branch or remote-tracking branch (a tag is named in full). `accept` and `seal --minted` default to `refs/heads/main`. They warn, offline and without stopping, when that local branch differs from its last-fetched remote copy.
- New minted-file seal `mintmark-seal-minted/v1` and `mintmark seal --minted --since <date> [--confirm-sha256 <hash>]`: after the minter's signing key may have been copied, the operator vouches for a minted file in place of its receipt, keeping its host, name, service, rotation and time, once its receipt verifies against a minter key committed at the base (`--base`, default `refs/heads/main`) and reached the base, on its first-parent history, before `--since` (a local date, or a time with a zone; not in the future); `verify` treats it as a minted secret and `verify --base` reports it as vouched for; `sign`, `move`, `rekey`, `accept` and `mint --replace` handle it; operator keys' `allowed_signers` entries gain the namespace.
- `mintmark verify --signed-by` also lists deletion approvals and minted-file seals.
- `mintmark render` retires a ledger entry once a verified deletion approval matches it, so the name can hold a new secret; a host that never saw the deletion refuses the reuse and names the approval and `mintmark ledger accept`.
- The secrets index, `mintmark.index`: one line per secret file under its folder with its content hash, so a deploy tool that watches one file redeploys when a secret changes. `mintmark index [<folder>...]` rewrites it; `move`, `edit`, `seal`, `rekey` and `accept` (for a deleted forbidden secret) keep it current.
- `mintmark verify` check 11 (`index`): fails when an index is missing a file, lists one that is gone, has an old hash, is malformed or unsorted, or sits inside another index's folder; with `--base`, also when a change deletes an index whose folder still holds secret files that no other index lists (moving an index to another folder level in one change passes).
- `mintmark rekey --server <url>` checks the minter in its closing reminder and drops the reminder once the minter has loaded the new files; an unreachable minter is a warning, not a failure.
- The local test kit's `setup.sh --tls` makes a throwaway CA and certificate for the local minter; `minter.sh renew` writes a renewed one and `minter.sh reload` sends `SIGHUP`; `minter.sh start` waits on `/healthz` and `status` reports `/readyz`.
- `http_error` lines are written at most once every 10 s, with a `suppressed` count (written once 10 s pass, or at shutdown, even if no further error comes); at most 1,000 addresses a minute get their own `attempts_summary`, the rest are counted as `other`.
- A reload that points `tls` at new files loads them first: if they do not load, the whole `mintmark.yaml` change is refused (`config_reload` `refused`) and retried at each check, instead of being applied with the old certificate still served.
- `mintmark healthcheck` says, when the minter serves a certificate other than `cert_file`, that the minter refused the new files or has not loaded them yet, and to look for `tls_reload_refused` or `config_reload` in its log.
- The local test kit's `setup.sh --loop` runs the whole loop: it pins the kit minter's key with `trust add`, mints with `mintmark mint`, verifies, renders on the kit host and starts a `docker compose` service that checks each name arrived (skipped without Docker); running it again mints nothing.
- `mintmark verify`'s line-endings hint also names `*.delete`, `*.sops.yaml` and `*.sops.json`, and the repository's `.gitattributes` keeps those and `mintmark.index` byte for byte.
- `scripts/install-tools.sh --sops-only [--prefix DIR]` installs only `sops`, checked against its pinned checksum, for a deploy host.
- `mintmark accept` for a deleted forbidden secret also takes the file out of its folder's `mintmark.index`.
- `mintmark token create` and `token rotate` without `--policy` read the first of `/config/policy.yaml` and `/repo/.mintmark/policy.yaml` that exists.
- `mintmark accept` brings the folder's `mintmark.index` up to date for a rollback, and for a deleted forbidden secret removes an `.accept` or `.seal` left beside it.
- `render`'s break-glass hint names `mintmark ledger accept` with the refused render's own `--dir`, `--service` and `--include`.
- `verify --base` labels an approved rotation with the secret's own rotation (`rotation: allowed` for a rollback of an allowed secret).
- `mintmark operator-key remove` warns when the key signed the policy the minter serves (`--policy`, or `/config/policy.yaml` and `/repo/.mintmark/policy.yaml`), since the minter then stops minting within 30 seconds.
- `mintmark edit` and `mintmark render` refuse a dotenv value Docker Compose would change on its way to the app: a `$`, a `\n` (stored by `sops` as a line break), a quote at its start, a space or tab at either end, or a space or tab before `#`.
- `mintmark version` and `mintmark --version` print the version, commit and build date the binary was built from.
- Releases: a version tag builds signed Linux and macOS binaries (amd64 and arm64), `.deb` and `.rpm` packages, SBOMs, and the signed minter image `ghcr.io/studlyspud/mintmark:vX.Y.Z` with no floating tag; see `docs/releasing.md`.
- A GitHub Action (`uses: StudlySpud/mintmark@…`) that downloads an exact release, checks its signature and checksum, and runs `mintmark verify --base` in CI.
- Weekly security issues: reachable govulncheck findings, and fixable High or Critical vulnerabilities in the published image, are reported as issues labelled `security`.
- `scripts/install-tools.sh --release-tools` installs the pinned release and scanning tools.
- The Dockerfile's `release` target builds the minter image from a prebuilt binary.
- `mintmark --help` (and `-h`, `help`) prints the commands and where the documentation starts.
- Refusals and errors that have a runbook name it (`docs/operator-guide.md, "<runbook>"`): `verify`'s trust-file, rotation and deletion failures, `render`'s ledger refusals and missing ledger, and `mint`'s refusals.
- Messages and help no longer cite product-spec requirement numbers; `policy check` names its checks in words.
- Release archives include `install-tools.sh`; its `--user-tools` installs only `sops` and `age`.
- Release archives include the agent skill, `skills/mintmark/SKILL.md`.
- `mintmark verify --staged`: checks the files staged for the next commit, read from Git's index, never the working tree; for a pre-commit hook (`examples/integration/pre-commit`). `--base HEAD` before the first commit checks with no base.
- `mintmark render` drops an acceptance by hand (`ledger accept`) that it covers and does not use, because the repository holds other content or no such secret; it says so, and JSON gains `dropped_acceptances`.
- `mintmark mint` refuses, before anything is sent, a name that a receipt in the checkout already has for that host, such as a secret moved to another folder (`identity_exists`).
