# Changelog

Notable changes to Mintmark, the software. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions:
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
- `mintmark signing-key show`: prints the minter's name, public key, fingerprint and `allowed_signers` line from the public key.
- `mintmark` with no command prints the commands and starts nothing.
- `mintmark serve` reloads `mintmark.yaml`, the signed policy, `.sops.yaml` and the operator keys without a restart: it checks their contents every 30 seconds and at once on `SIGHUP`, applies a valid change whole (`config_reload`), keeps the last valid state on a bad one (`policy_rejected`), and asks for a restart to change `name`, `repository`, `listen` or `signing_key_file`. A minter that was not ready becomes ready once a valid set loads. A bad reload keeps the last valid policy only while the operator keys still trust its signers: removing or expiring that key makes the running minter drop it and go not ready.
- `mintmark.yaml` refuses a `trusted_proxies` range wider than /8 for IPv4 or /16 for IPv6.
- `mintmark serve` keeps an audit record in its data directory: every request made with a valid token and every reload goes to `audit.jsonl`, never rotated, with a warning once a day past 100 MB; requests refused before a valid token go to `attempts.jsonl` instead, rotated at 10 MiB with five older files kept, and past `auth_failures_per_ip_per_minute` an address's attempts are summarised once a minute. The `401` refusals are no longer `mint` log lines.
- `mintmark token create|rotate|revoke` and `mintmark operator-key add|remove` append their own event to the data directory's `audit.jsonl`; a running minter logs the same change at its next check.
- Audit events reach stdout at every `log.level`; across all addresses at most 600 per-address attempt lines are written a minute, the rest are summarised; a line cut short by a failed write no longer joins the next one.
- When `mintmark serve` cannot write `audit.jsonl` it keeps minting and remembers the failure until a write succeeds; `/readyz` will report it as the warning `audit_write_failing`.
- `mintmark serve` enforces `limits`: past `per_token_per_minute` or `global_per_minute` a token gets `429 rate_limited` with `Retry-After`; an address past `auth_failures_per_ip_per_minute` (IPv6 counted per /64) gets `429` before any token it presents is checked. New limits apply at the next request after a reload. An address is blocked only by its own failures; past the 10,000 addresses the minter tracks, further addresses are not limited per address. A token's rate-limit refusals past its first `per_token_per_minute` in a minute are counted into one `mint_rate_limited_summary` audit event per token per minute.
- `mintmark serve` caps requests in progress at 32 (`429` at once past it) and open connections at 256, and its write timeout is now 50 s, so a mint that completes always gets its response.
- `trusted_proxies` now acts: from a listed proxy the client is the rightmost `X-Forwarded-For` address not itself a proxy, and a malformed `X-Forwarded-For` or an `X-Forwarded-Proto` other than `http`/`https` is refused with `400`. The mint line gains `scheme` behind a proxy.
- `mintmark serve` answers `GET /healthz` (`200 ok` while serving) and `GET /readyz` (each check, the loaded policy's serial, hashes and signers, the audit file's size, and `warnings`: `audit_file_large`, `audit_write_failing`); neither takes a request slot or counts against a limit.
- New `mintmark healthcheck`: asks the local minter's `/readyz` and exits 0 when ready, 1 when not; the image declares it as its `HEALTHCHECK`.
- `mintmark serve` serves native TLS with `tls: { cert_file, key_file }`: HTTPS only, Go's default versions and ciphers, a key readable by group or others refused unopened. A renewed pair is picked up at the next check or `SIGHUP` without a restart (`tls_reloaded`); a broken one, or one not valid yet or expired, is refused, keeping the serving pair (`tls_reload_refused`). The certificate's subject, fingerprint and expiry are logged (`tls_loaded`) and shown in `/readyz`, with the warning `tls_certificate_expiring` within 14 days of expiry, also logged daily. `mintmark healthcheck` speaks TLS, trusting exactly the configured certificate and failing once it has expired, and prints `ready`, `not ready: <failing checks>` or `unreachable: <cause>`.
- `mintmark serve` answers `GET /v1/hosts` (the token's hosts that the loaded policy names, each with its path template, and the loaded policy's and `.sops.yaml`'s serial, hash and signer) and `GET /v1/types` (the secret types, their parameter bounds and output), both with a token, and `GET /v1/openapi.json`, an OpenAPI 3.1 description of the API, without one.
- New `mintmark minter-status --server <url>`: compares the trust files the minter has loaded (from `/readyz`) with the local policy and `.sops.yaml`, naming each that differs; https only, plain http only to loopback or with `--allow-http`, which then warns on every call; it follows no redirect and refuses an answer holding control characters.
- `mintmark rekey --server <url>` checks the minter in its closing reminder and drops the reminder once the minter has loaded the new files; an unreachable minter is a warning, not a failure.
- The local test kit's `setup.sh --tls` makes a throwaway CA and certificate for the local minter; `minter.sh renew` writes a renewed one and `minter.sh reload` sends `SIGHUP`; `minter.sh start` waits on `/healthz` and `status` reports `/readyz`.
- `http_error` lines are written at most once every 10 s, with a `suppressed` count (written once 10 s pass, or at shutdown, even if no further error comes); at most 1,000 addresses a minute get their own `attempts_summary`, the rest are counted as `other`.
