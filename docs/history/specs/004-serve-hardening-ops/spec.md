# Feature Specification: Hardening and operations for `mintmark serve`

**Feature Branch**: `claude/project-thread-djvlkq`

**Created**: 2026-12-14

**Status**: Draft

**Input**: Milestone 5 of the product spec (`docs/product-spec.md`, section 14). Native TLS with
certificate reload (N22, F30, issue #25); rate limits, timeouts and concurrency caps (N5, N6);
response headers (N9); health endpoints and `mintmark healthcheck` (7.2, N13 to N16); logs and
the audit log (7.3, N17 to N20); configuration reload (F30); API discovery (4.7, F35 to F37);
reporting the loaded trust files (F82), with `mintmark minter-status` and `rekey --server`;
`trusted_proxies` acting, with a range that trusts nearly every address refused (issue #24); and the path prefix of N22, settled as the reverse proxy's job.

**How to read this spec.** The product spec is the source of truth. This spec selects which of
its requirements milestone 5 delivers, fixes the details the product spec leaves to it, and says
how each is shown to work. Where it names a requirement (F30, N22, ...), the product spec's text
applies unchanged and is not repeated here. The feature specs of milestones 2 to 4
(`specs/001-receipt-verify-ci/` to `specs/003-serve-mint-tokens/`) and the as-built reference
(`docs/reference/`) describe what this milestone builds on; what they fix stays fixed unless a
requirement below says otherwise.

## Clarifications

### Session 2026-12-14

- Q: What should the minter do if `trusted_proxies` trusts nearly every address? → A: Refuse it.
  An IPv4 range wider than /8 or an IPv6 range wider than /16 is fatal at startup and refused at
  reload (the previous configuration stays in force), naming the line. It limits only the proxy
  list, never which clients may connect. No override setting (issue #24).
- Q: How should the minter notice that a file it uses has changed? → A: It checks its files every
  30 seconds and reloads only what changed, and also reloads at once on `SIGHUP`. No reliance on
  the operating system's file-change notifications, which miss files replaced under a Docker
  mount (F30).
- Q: Where should the audit record go when an admin command runs through `docker exec`? → A: Both.
  The command appends its event to `/data/audit.jsonl` at once; the running minter, noticing the
  change to the token store or operator keys within 30 seconds, writes a matching event to its own
  log, so the container's log view shows it too (N19, N20).
- Q: Should the minter itself serve under a sub-path such as `/mintmark/`, or leave that to the
  reverse proxy? → A: Leave it to the proxy. The minter always serves at `/`; the operator guide
  shows the one-line prefix strip for Caddy, Traefik and nginx. Product spec N22 changed first.
- Q: How big should the audit file in `/data` be allowed to grow? → A: Split it so a flood cannot
  erase real records (the operator's own option, after noting that plain rotation would let junk
  push real records out). Events made with a valid token, admin changes and reloads go to
  `/data/audit.jsonl`, never rotated. Attempts refused before a valid token is accepted (`401`,
  and `429` from the per-address and concurrency limits) go to `/data/attempts.jsonl`, rotated at
  10 MB with the newest 5 kept, under the same lock as the token store. Past the per-address
  failure limit, one summary event per address per minute carries the count instead of one per
  attempt, on stdout too. Product spec N18 and N20 changed first.
- Q (follow-up): Should a stolen valid token's mint flood be guarded against filling the disk? →
  A: Yes, by a warning only: past 100 MB, `audit_file_large` is logged once a day and shown on
  `/readyz`; nothing is deleted.
- Q (follow-up): How does a size or expiry warning reach the operator's monitors (Komodo, Gatus)?
  → A: `/readyz` carries a stable `warnings` list of fixed codes (`audit_file_large`,
  `audit_write_failing`, `tls_certificate_expiring`), empty when all is well, and stays `200` and ready while it is
  non-empty. A warning never fails `mintmark healthcheck`, so Docker and Komodo keep showing the
  container healthy and never restart it for one. The operator guide shows a second Gatus check on
  `/readyz` with the condition `len([BODY].warnings) == 0`, which alerts on any warning, beside the
  usual `[STATUS] == 200` check for readiness.
- Q: Should `/healthz` and `/readyz` be reachable from the internet when the minter is published through a public route? → A: No, by deployment, not code: the public route forwards only `/v1/*`; the health endpoints, which reveal the loaded policy's hashes and signers and the audit file's size, stay on the LAN for Komodo, Gatus, `minter-status` and `rekey --server`, which are run against the LAN or VPN address. The minter itself is unchanged (FR-013, FR-028; phase 6 review M1, operator, 2026-12-15).
- Q: When the minter is already tracking failed logins from 10,000 addresses, can failures from further addresses block clients that never failed? → A: No. An address is blocked only by its own failures; addresses past the tracking limit are not limited per address (the global and per-token limits still apply), since guessing a 32-byte token secret is hopeless at any rate (FR-005; phase 5 review M1, operator, 2026-12-15).
- Q: Does a valid token that keeps retrying past its rate limit add one `audit.jsonl` line per refusal? → A: No. In each minute its first `per_token_per_minute` rate-limit refusals are `mint` events, and the rest are counted into one `mint_rate_limited_summary` audit event per token per minute, so the file grows only as fast as the limits allow (FR-016, N18; phase 5 review M3, operator, 2026-12-15).
- Q: When the minter cannot write `/data/audit.jsonl` (disk full, permissions), does it stop minting? → A: No. It keeps minting, the events still reach stdout, and `/readyz` carries the warning `audit_write_failing` from the failed write until a write succeeds, so the operator's warnings monitor alerts (FR-018; phase 4 review M1, operator, 2026-12-15).
- Q: With native TLS, should a serving certificate that has expired still count as healthy? → A: No for `mintmark healthcheck`: it fails once the configured certificate has expired, since every real client then refuses the minter, so Docker and Komodo show it unhealthy. `/readyz` keeps its meaning (ready means it can mint) and its `tls_certificate_expiring` warning. No effect when a reverse proxy serves TLS (FR-014; phase 7 review M1, operator, 2026-12-15).
- Q: When the operator removes or expires the key that signed the policy in force, does a running minter keep that policy? → A: No. It drops it and is not ready until a policy signed by a trusted key loads; other bad reloads still keep the last good policy (FR-009, F41; phase 3 review H1).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The operator serves the minter over TLS and renews its certificate without a restart (Priority: P1)

The operator runs the minter without a reverse proxy. They put a certificate and key on the
host, name them under `tls:` in `mintmark.yaml`, and start the minter; it now answers only
HTTPS. Sixty days later their certificate tool writes a renewed pair over the old files. The
minter picks the new pair up without a restart and logs which certificate it now serves. Once the
renewal tool writes a broken key by mistake: the minter keeps serving the old pair, logs why, and
connections never fail.

**Why this priority**: Native TLS was promised as an equal choice to a reverse proxy (N22, the
milestone 4 clarification), and certificates that need a restart to renew are a recurring outage.

**Independent Test**: Start the minter with a throwaway certificate; connect with a client that
trusts it; replace the pair with a new one, then with a broken one; check which certificate each
new connection receives, and the log.

**Acceptance Scenarios**:

1. **Given** `tls: { cert_file, key_file }` with a valid pair, **When** the minter starts,
   **Then** it serves HTTPS only on its listen address, and logs the serving certificate's
   subject, SHA-256 fingerprint and expiry, never the key (N22).
2. **Given** a key file readable by group or others, **When** the minter starts, **Then** it exits
   naming the file and its mode, without opening it (6.3).
3. **Given** a serving minter, **When** a new valid pair replaces the files, **Then** new
   connections get the new certificate with no restart, connections in progress finish, and the
   log says which pair now serves (F30).
4. **Given** a serving minter, **When** the replacement is broken (unparsable, a key that does not
   match the certificate, a group-readable key, or a certificate already expired), **Then** the
   minter keeps serving the previous pair and logs why the new one was refused (F30).
5. **Given** a serving certificate that expires within 14 days, **Then** the minter logs a warning
   at start, on each reload and once a day, and `/readyz` shows the expiry and the warning
   `tls_certificate_expiring`, still answering `200`.
6. **Given** a plain HTTP request to a TLS listener, **Then** it gets no answer from Mintmark's
   handlers (the TLS handshake fails), so nothing is ever served without TLS by accident.

---

### User Story 2 - The minter survives abuse without falling over or giving way (Priority: P1)

A misbehaving agent sends a hundred mint requests a minute; a scanner on the network tries
thousands of made-up tokens; a slow client opens connections and sends a byte a second. The minter
answers the agent with `429` once it passes its per-token limit, slows the scanner to its
per-address limit for failed authentication, and closes the slow connections, while a well-behaved
agent on another token keeps minting.

**Why this priority**: N5 and N6 are musts, and the minter holds the keys that sign what CI
trusts: it must not be brute-forced or exhausted.

**Independent Test**: Against the kit's minter, exceed each limit in turn and check the `429`,
`Retry-After` and audit event; open slow and idle connections past the caps and check they are
closed while a normal request still succeeds.

**Acceptance Scenarios**:

1. **Given** `limits.per_token_per_minute: 30`, **When** one token sends a 31st request within a
   minute, **Then** it gets `429 rate_limited` with `Retry-After`, while another token is
   unaffected (N5).
2. **Given** `limits.global_per_minute`, **When** all tokens together pass it, **Then** every
   further token request in that minute gets `429` (N5).
3. **Given** `limits.auth_failures_per_ip_per_minute: 10`, **When** one client address fails
   authentication an 11th time within a minute, **Then** every request from that address that
   presents a token gets `429` until the minute passes, before its token is checked, so guessing
   cannot continue at speed (N5).
4. **Given** a request from a trusted proxy carrying `X-Forwarded-For`, **Then** the limits count
   the forwarded client address; from any other peer the header is ignored and the peer's own
   address counts (N5, N22).
5. **Given** a client that sends headers or a body too slowly, holds an idle connection, or keeps
   a request running past the total time allowed, **Then** the connection is closed at the fixed
   limit (N6).
6. **Given** more requests in progress than the concurrency cap, **Then** the extra requests get
   `429 rate_limited` with `Retry-After` at once instead of queueing, and requests within the cap
   are unaffected (N6).
7. **Given** a request that is not valid HTTP (Go's own fixed-text `400`, `431`, `501`, `505`),
   **Then** it too counts against the connection limits and timeouts (issue #25).
8. **Given** every response, including `429` and the new endpoints, **Then** it carries
   `Cache-Control: no-store` and no server or version banner (N9).

---

### User Story 3 - The operator changes configuration and trust files without restarting (Priority: P1)

After a re-key, the operator signs a new `.sops.yaml` and policy and deploys them. The minter
loads them without a restart, logs the new serial and hashes, and mints to the new recipients.
When an unsigned edit to the policy is deployed by mistake, the minter refuses it, keeps minting
under the last valid policy, and records the rejection as an audit event. Raising a rate limit in
`mintmark.yaml` takes effect the same way. Adding the first operator key with `docker exec` makes
a new minter ready without a restart.

**Why this priority**: F82 depends on it (a hand-installed minter picks up a new `.sops.yaml`
without a restart), and a minter that must restart for every change is a minter whose changes get
put off.

**Independent Test**: With the kit's minter running, change each reloadable file in turn, validly
and invalidly; check the log, audit events, `/readyz`, and which recipients the next mint uses.

**Acceptance Scenarios**:

1. **Given** a running, ready minter, **When** a newly signed policy and `.sops.yaml` with a
   higher `serial` are deployed, **Then** the minter loads them without a restart, logs a
   `config_reload` audit event with the new serial, hashes and signers, and the next mint uses
   the new recipients (F30, F82, F86).
2. **Given** a running minter, **When** a policy or `.sops.yaml` that fails any check of milestone
   4's load (unsigned, wrongly signed, edited, lower `serial`, hash mismatch, F62) is deployed,
   **Then** the minter keeps the last valid pair, keeps minting with it, and logs a
   `policy_rejected` audit event naming the cause (F30, N19, N12).
3. **Given** a running minter, **When** `mintmark.yaml` changes `limits`, `trusted_proxies`,
   `log.level` or the `tls` file paths, **Then** the change takes effect without a restart; a
   change that fails validation keeps the whole previous configuration and logs the error (F30).
4. **Given** a running minter, **When** `mintmark.yaml` changes a setting that cannot change while
   running (`name`, `repository`, `listen`, `signing_key_file`, or turning `tls` on or off),
   **Then** the minter keeps its current configuration entirely and logs that the change needs a
   restart.
5. **Given** a not-ready minter with no operator key, **When** the operator runs `operator-key add`
   in its container, **Then** the minter becomes ready without a restart once the signed policy
   loads (6.3, 8.1).
6. **Given** a reload, **Then** a mint in progress finishes under the configuration and trust it
   started with; no mint ever mixes the old and new.
7. **Given** a running minter, **When** any reloadable file changes, **Then** the minter notices
   within 30 seconds by checking the files' contents itself, and at once when sent `SIGHUP`
   (`docker kill -s HUP mintmark`); a check that finds nothing changed reloads nothing and logs
   nothing (F30).

---

### User Story 4 - Monitors and the container platform see whether the minter is healthy (Priority: P1)

Komodo's container view shows the minter healthy. An external monitor polls `/readyz` every
minute and alerts when the minter cannot mint, and the body says which check fails and which
policy and `.sops.yaml` are loaded. A minter that is up but not ready is not restarted in a loop,
because a restart would not fix it.

**Why this priority**: N13 to N15 are musts, and the reference compose entry's `healthcheck` waits
on `mintmark healthcheck` (7.4).

**Independent Test**: Poll both endpoints on a ready and a not-ready minter, and run `mintmark
healthcheck` in the container in each state, with plain HTTP and with native TLS.

**Acceptance Scenarios**:

1. **Given** a serving minter, ready or not, **When** `GET /healthz` is requested, **Then** it
   returns `200` and `ok` (N13).
2. **Given** a ready minter, **When** `GET /readyz` is requested, **Then** it returns `200` with
   each check of N14 as `ok`, and the SHA-256 and signer of the loaded policy and `.sops.yaml`, and
   the policy's `serial` (F82), and a `warnings` list, empty unless a warning code applies
   (`audit_file_large`, `audit_write_failing`, `tls_certificate_expiring`); **given** any failing check, `503` with that
   check `failing` and the detail only in the log (N14). A warning alone never makes it `503`.
3. **Given** the container, **When** `mintmark healthcheck` runs, **Then** it calls `/readyz` on the
   minter's own listen address, over TLS when `tls` is configured (trusting exactly the configured
   certificate), and exits `0` when ready and `1` otherwise, with no shell or `curl`; a warning
   does not change its exit code (N15).
5. **Given** a Gatus check on `/readyz` with the condition `len([BODY].warnings) == 0`, **Then** it
   passes on a healthy minter and fails while any warning applies, so the operator is alerted
   without the container being marked unhealthy.
4. **Given** an external monitor polling both endpoints every minute, **Then** neither counts
   against any rate limit or adds noticeable load (N16).

---

### User Story 5 - Every mint and every administrative change leaves an audit record (Priority: P1)

The operator wants to know which agent minted what, when, and what was refused. Each mint
request made with a valid token, successful or not, produces exactly one audit event on stdout and
in `/data/audit.jsonl`, with names and hashes and never a value. Token creation and revocation,
operator-key changes, reloads and rejected policies are audit events too. When the container is
recreated, the audit file survives in `/data`. When a scanner floods the minter with junk tokens,
its attempts go to a separate, capped file and are summarised once a minute, so the real record is
never pushed out and the disk never fills.

**Why this priority**: N17 to N19 are musts; an audit trail is how a misused token is noticed.

**Independent Test**: Run every success and failure path of the kit's minter and the admin
commands; check stdout and the audit file each have exactly the events expected, in the N18 shape,
and that no generated value appears in either at any log level.

**Acceptance Scenarios**:

1. **Given** any mint request made with a valid token, **Then** exactly one `mint` audit event is
   written to stdout and `/data/audit.jsonl`, with `outcome` `minted`, `validated`, `refused`
   (with the error code, the per-token and global `rate_limited` included) or `failed`, in the
   shape of N18 (N18).
2. **Given** `token create`, `rotate` or `revoke`, or `operator-key add` or `remove`, **Then** an
   audit event records who (token id and name, operator key name and fingerprint) and what, never a
   token or its hash, appended by the command itself to `/data/audit.jsonl` (N19, N20).
   **And** the running minter, within 30 seconds, writes a matching event to its own log, naming
   what changed (token ids and names created, rotated or revoked; operator keys added or removed),
   so it shows in the container's log view; the minter writes that event to stdout only, so the
   file holds each change once.
3. **Given** a reload or a rejected policy, **Then** an audit event records it (N19).
4. **Given** the minter restarts or its container is recreated, **Then** earlier audit events are
   still in `/data/audit.jsonl`, one JSON object per line (N20).
5. **Given** the audit file cannot be written (disk full, permissions), **Then** the event still
   goes to stdout, the failure is logged once, minting continues, and `/readyz` shows the warning
   `audit_write_failing` (status still `200`) until a write to the file succeeds again.
6. **Given** a request on a token route refused before a valid token is accepted (`401`, or `429`
   from the per-address or concurrency limit), **Then** it is recorded as a refused attempt in
   `/data/attempts.jsonl` and on stdout, never in `/data/audit.jsonl` (N18, N20).
7. **Given** one address sending thousands of junk tokens a minute, **Then** its first attempts
   up to `auth_failures_per_ip_per_minute` are recorded one by one, and after that one summary
   event per address per minute gives the count; `/data/audit.jsonl` gains nothing from it, and
   `/data/attempts.jsonl` never exceeds 10 MB, with at most 5 older files kept (N18, N20).

---

### User Story 6 - An agent learns the API from the minter itself (Priority: P2)

An agent with a token asks the minter which hosts it may mint for, where each host's files will
be written, which secret types exist with their bounds, and how the API is shaped, rather than
guessing from documentation it may have memorised wrongly.

**Why this priority**: F35 to F37 are shoulds; they make agents reliable but minting works without
them.

**Independent Test**: With tokens permitted for different hosts, request each discovery endpoint
and compare with the policy and the mint API reference; check the OpenAPI description against the
routes the minter actually serves.

**Acceptance Scenarios**:

1. **Given** a token permitted for `app-host-01` and `app-host-02`, **When** it requests
   `GET /v1/hosts`, **Then** it gets exactly those two hosts, each with its path template, and the
   loaded policy's and `.sops.yaml`'s SHA-256 and signer (F35, F82); a host the policy dropped is
   left out, and a host it does not name is never listed.
2. **When** a token requests `GET /v1/types`, **Then** it gets each type of F3 with its bounds
   (F36).
3. **When** anyone requests `GET /v1/openapi.json`, **Then** it gets an OpenAPI description whose
   paths, methods, request schema, response schemas and error codes match what the minter serves,
   checked by a test (F37).
4. **Given** a not-ready minter, **Then** `GET /v1/hosts` and `GET /v1/types` answer as a mint
   does (`401`, then `503 not_ready`), and `openapi.json` still answers.

---

### User Story 7 - After a re-key, the operator sees at once whether the minter has caught up (Priority: P2)

The operator re-keys a host with `mintmark rekey --server https://mint.example.com`. The command
ends by checking the minter and says it is still on the previous `.sops.yaml`. After the minter
reloads, `mintmark minter-status --server …` says it is up to date.

**Why this priority**: F82 is a must, and without it a forgotten minter update shows up only as a
puzzling CI failure on the next mint.

**Independent Test**: Against the kit's minter, re-key with `--server` before and after the minter
loads the new files; run `minter-status` in each state, and against a minter that is not ready or
not reachable.

**Acceptance Scenarios**:

1. **Given** local `.mintmark/policy.yaml` and `.sops.yaml` matching what the minter has loaded,
   **When** `mintmark minter-status --server <url>` runs, **Then** it says the minter is up to date
   and exits `0` (F82).
2. **Given** the minter has an older policy or `.sops.yaml` than the local files, **Then** it names
   each file that is out of date, with both hashes and serials, and exits non-zero (F82).
3. **Given** `mintmark rekey --server <url>`, **When** the re-key finishes, **Then** it checks the
   minter in the same way and ends with the reminder of F78 step 6 when it is out of date.
4. **Given** a plain `http://` address other than loopback, **Then** `minter-status` and
   `rekey --server` refuse it without `--allow-http`, as the mint client will (N12).

---

### User Story 8 - The operator deploys behind a reverse proxy, with the client's real address (Priority: P2)

The operator puts Caddy or Traefik in front of the minter. They list the proxy's address in
`trusted_proxies`, and the minter's rate limits and audit events use each client's real address.
When they write `0.0.0.0/0` by mistake, the minter does not silently let any client choose its own
address.

**Why this priority**: A reverse proxy is the other equal choice of N22, and without
`trusted_proxies` every request seems to come from the proxy, so one client's failures lock out
all of them.

**Independent Test**: Send requests with and without `X-Forwarded-For` from a trusted and an
untrusted peer; check the audit event's `client` and which address the limit counts. Start with
each too-broad range.

**Acceptance Scenarios**:

1. **Given** a request from a peer inside `trusted_proxies` with `X-Forwarded-For`, **Then** the
   client address is the rightmost address in the header not itself inside `trusted_proxies`, and
   it is recorded as `client` (N22, N18).
2. **Given** a request from a peer outside `trusted_proxies`, **Then** `X-Forwarded-For` and
   `X-Forwarded-Proto` are ignored entirely (N22).
3. **Given** a trusted peer sending a malformed `X-Forwarded-For`, **Then** the request is refused
   with `400 invalid_request`, never repaired (N3).
4. **Given** a range in `trusted_proxies` wider than /8 (IPv4) or /16 (IPv6), such as `0.0.0.0/0`
   or `::/0`, **Then** the minter does not start, and its log names the line and the rule; the same
   range arriving by reload is refused and the previous configuration stays in force (issue #24).
5. **Given** a proxy serving the minter under `/mintmark/` and stripping the prefix, **Then**
   every endpoint works through it unchanged, and the OpenAPI description names no absolute
   server address, so it holds under any prefix (N22).

---

### Edge Cases

- A certificate renewal tool writes the certificate and the key as two separate steps: between
  them the pair does not match. The minter keeps the old pair and picks up the matching pair on
  the next check, without logging a failure for every half-written state more than once.
- A file replaced (rather than rewritten in place) under a single-file Docker bind mount stays the
  old file inside the container, whatever the minter does. The operator guide and the reference
  compose entry mount directories for anything that changes while running (certificates, trust
  files), or say that a redeploy recreates the container.
- The policy and `.sops.yaml` are deployed one after the other: a new policy whose
  `sops_config_sha256` names a `.sops.yaml` not yet in place fails F86's hash check until the
  second file arrives; the minter keeps the last valid pair meanwhile and loads the new one when
  both match.
- A reload while mints are in progress: each mint finishes under what it started with (User
  Story 3, scenario 6).
- Reverting to an older validly signed policy by hand is still refused by F86's serial rule after
  a reload, exactly as at startup.
- The token store and the audit file are written by both the running minter and admin commands in
  the same data directory: neither may corrupt the other's writes.
- A client exactly at a rate limit's boundary, and a clock that jumps: limits use a monotonic clock
  and never refuse more than the configured rate over any minute.
- An address that fails authentication from behind a shared NAT locks out other clients behind
  the same address for up to a minute; that is accepted, and documented.
- `X-Forwarded-For` holding many addresses, or several such headers: bounded by the 8 KiB header
  limit, and every address is parsed strictly.
- `/healthz`, `/readyz`, `/v1/signing-key` and `/v1/openapi.json` need no token, so they are not
  counted by the token limits; the connection cap and timeouts still bound them, and the
  signing-key and OpenAPI endpoints also take a request slot. `/healthz` and `/readyz` take no
  request slot, so a monitor sees readiness while mints fill the cap.
- `/data/audit.jsonl` is never rotated, so only a valid token or the operator can grow it; the
  per-token and global rate limits bound how fast. Normal use adds well under 1 MB a year.
- A stolen valid token can still grow `/data/audit.jsonl`, but only as fast as the rate limits
  allow: at the defaults, about 250 MB a day for one token mint-flooding 32-secret requests, and
  about 1 GB a day at the global limit. Such a flood is loud in the log, and revoking the token
  stops it. Guard (operator, 2026-12-14): once the file passes 100 MB the minter logs a warning
  once a day and `/readyz` shows its size and the warning `audit_file_large`, while readiness
  stays `200` and nothing is ever deleted.
- A summary event must still say which address flooded, how many attempts, and over which minute,
  so a flood is visible without one line per attempt.
- `mintmark healthcheck` in a container whose minter listens on all interfaces calls the loopback
  address; one bound to a specific address is called on that address (phase 6 review L1); with
  TLS it checks the configured certificate, not a name, so a certificate for
  `mint.example.com` still passes.
- No value appears in any new log line, audit event, `/readyz` body, discovery response or
  `minter-status` output, at any log level (N2).

## Requirements *(mandatory)*

### Functional Requirements

**Native TLS (N22, F30, issue #25)**

- **FR-001**: With `tls:` set, the minter MUST serve only HTTPS on its listen address, loading the
  certificate and key with Go's standard TLS library, in one package only, never logging the key
  or anything derived from it other than the certificate's public details (N22, invariant 2's one
  named exception). `internal/archtest` MUST be extended so no other package loads a TLS or other
  private key.
- **FR-002**: The key file MUST be refused when readable by group or others, at startup (fatal) and
  at reload (keep the previous pair), checked before opening it (6.3), and looked at again after
  the load: a key file replaced or changed in between is not served, and the next check tries again.
- **FR-003**: A renewed pair MUST be picked up without a restart; a pair that fails to load, does
  not match, or is not valid now (not yet valid, or expired) MUST be refused, keeping the previous pair, and logged with the cause.
  The serving certificate's subject, SHA-256 fingerprint and expiry MUST be logged at start and on
  each change, and its expiry shown on `/readyz`.
- **FR-004**: TLS settings MUST be Go's standard library defaults (TLS 1.2 and later, its default
  cipher suites); there is no cipher or version setting. The certificate comes from the operator;
  the minter never obtains one itself (N7: no outbound network).

**Limits, timeouts and caps (N5, N6)**

- **FR-005**: The three rate limits of `limits` (6.2) MUST act: per token, globally across tokens,
  and for authentication failures per client address, each answering `429 rate_limited` with
  `Retry-After` in whole seconds. The authentication-failure limit MUST be checked before a token
  is, so it slows guessing. An address MUST be blocked only by its own failures: while the
  minter's memory of addresses (10,000) is full, a further address is not limited per address,
  never blocked by others' failures. Requests without a token on the open endpoints count against none of
  them.
- **FR-006**: The minter MUST bound header read time, total request time, idle connection time,
  the number of concurrent requests (the request cap) and the number of open connections, at fixed values the plan
  sets and the reference documents. Requests over the concurrency cap MUST get `429` at once.
  These limits MUST also bound requests that Go's HTTP server answers itself (issue #25), and
  the fixed `http_error` log event MUST be limited in how often it is written, so a scanner sending
  malformed requests cannot flood the log (milestone 4 phase 6 re-review note). The read, mint and
  write times MUST be set as one budget, so a request that mints is never cut off before its
  response is written (milestone 4 phase 6 review note).
- **FR-007**: Every response on every route, error and `429` included, MUST carry
  `Cache-Control: no-store` and no `Server` or version header (N9).

**Reload (F30)**

- **FR-008**: The minter MUST reload, without a restart: `mintmark.yaml`'s `limits`,
  `trusted_proxies`, `log.level` and `tls` file paths; the TLS pair; the policy and `.sops.yaml`
  with their signatures; and the trusted operator keys. Each reload validates everything first and
  applies all of it or none of it (F30).
- **FR-009**: A trust reload MUST apply exactly milestone 4's load (F62, F86, signatures) through
  the same code; a failure keeps the last valid policy and `.sops.yaml` in force, and is a
  `policy_rejected` audit event (N12, N19). A minter that was not ready becomes ready when a valid
  set loads. The trust in force is kept only while the operator keys still vouch for it: every
  check MUST confirm that each key which signed the policy and `.sops.yaml` in force is still in
  the operator key file, within its `valid-after`/`valid-before` dates and namespaces. If one is
  not (removed, expired, or the file is missing, empty, unreadable or lists the minter's own
  key), the minter drops the trust and is not ready, logged as `not_ready` naming the key, until
  a set signed by a trusted key loads (F41; phase 3 review H1, the operator 2026-12-14).
- **FR-010**: Changes to `name`, `repository`, `listen`, `signing_key_file`, or turning `tls` on or
  off, MUST be refused at reload, keeping the whole current configuration, and logged as needing a
  restart.
- **FR-011**: A mint in progress MUST finish under the configuration and trust it started with;
  the previous trust (including its private copy of `.sops.yaml`) MUST NOT be released while any
  request still uses it (milestone 4 phase 6 review note).
- **FR-012**: The minter MUST check every reloadable file for a change every 30 seconds, by its
  content rather than by operating-system change notifications, and MUST also reload on `SIGHUP`.
  An unchanged check reloads and logs nothing; a failure already logged for the same file content
  is not logged again until the content changes (F30).

**Health (7.2)**

- **FR-013**: `GET /healthz` and `GET /readyz` MUST behave as N13 and N14 say, with `/readyz`
  reporting the loaded policy's `serial`, and the SHA-256 and signer of the policy and
  `.sops.yaml`, the TLS certificate's expiry when TLS is on (F82), the size of
  `/data/audit.jsonl`, and a `warnings` list of fixed codes (`audit_file_large` past 100 MB,
  `audit_write_failing` while the minter's last write to `/data/audit.jsonl` failed,
  `tls_certificate_expiring` within 14 days of expiry), empty otherwise. A warning MUST NOT make
  `/readyz` fail or `mintmark healthcheck` exit non-zero. Both endpoints MUST need no token and
  count against no rate limit.
- **FR-014**: `mintmark healthcheck` MUST read the minter's configuration, call `/readyz` on its
  listen address, through the loopback interface when it listens on all interfaces (over TLS trusting exactly the configured
  certificate, when `tls` is set, and failing once that certificate has expired, though `/readyz` is unchanged), and exit `0` or `1` within 5 seconds (N15). The image MUST
  declare it as its `HEALTHCHECK`, and the reference compose entry's `healthcheck` stops being
  marked as future (7.4).

**Logs and audit (7.3)**

- **FR-015**: Every log line MUST be one JSON object on stdout (N17), and no line, at any level,
  may carry a generated value, a token, a token hash, a request body or a private key (N2).
- **FR-016**: Every mint request made with a valid token MUST produce exactly one `mint` audit
  event in the shape of N18, except that a token's `429` refusals from the per-token or global
  limit past its first `per_token_per_minute` in a minute MUST instead be counted into one
  `mint_rate_limited_summary` audit event per token per minute, with the count and the minute. A request on a token route refused before a valid token is accepted
  MUST be a refused-attempt event instead: one by one up to the address's
  `auth_failures_per_ip_per_minute` in a minute, then one summary event per address per minute with
  the count, the minute and the outcome codes; the same applies on stdout (N18).
- **FR-017**: Token administration, operator-key changes, reloads and rejected policies MUST be
  audit events (N19). An admin command MUST append its own event to `/data/audit.jsonl`; the
  running minter MUST notice the change to the token store or operator keys within 30 seconds and
  write a matching event to stdout (not to the file again), so the change appears in the
  container's log. The event carries ids, names, hosts and fingerprints, never a token or hash.
- **FR-018**: Every audit event MUST also be appended to `/data/audit.jsonl`, and every
  refused-attempt event to `/data/attempts.jsonl`, both mode 0600, one event per line, under the
  same lock discipline as the token store so the minter and an admin command can write at once
  (N20). `/data/audit.jsonl` MUST never be rotated or trimmed by Mintmark. `/data/attempts.jsonl`
  MUST be rotated when it reaches 10 MB (`attempts.jsonl.1` to `.5`, the oldest deleted). Failure
  to write either file MUST NOT stop minting; it is logged once. While the minter's last write to
  `/data/audit.jsonl` failed, `/readyz` MUST carry the warning `audit_write_failing`; the next
  successful write clears it (FR-013).

**Discovery (4.7)**

- **FR-019**: `GET /v1/hosts` (token) MUST list exactly the hosts the presenting token may use that
  the loaded policy names, each with its filled-in path template, plus the loaded trust files'
  hashes and signers (F35, F82).
- **FR-020**: `GET /v1/types` (token) MUST list every secret type of F3 with its bounds (F36).
- **FR-021**: `GET /v1/openapi.json` (no token) MUST serve an OpenAPI description of exactly the
  routed API; a test MUST fail when the description and the routes, request rules or error codes
  differ (F37).

**Reporting the loaded trust files (F82)**

- **FR-022**: `mintmark minter-status --server <url>` MUST compare the minter's reported policy and
  `.sops.yaml` with the local files (`--policy`, `--sops-config`, as the operator commands find
  them), say which is out of date, and exit `0` when both match and the minter is ready, `1` when
  either differs or the minter is not ready, and `2` on a usage or connection error or an answer
  that does not parse.
- **FR-023**: `mintmark rekey` MUST accept `--server <url>` and, after a re-key, run the same check
  and report the result in its closing reminder (F78 step 6).
- **FR-024**: Both MUST refuse a plain `http://` address other than loopback without
  `--allow-http`, and verify HTTPS against the system's trusted certificates.

**Trusted proxies and path prefix (N22, issue #24)**

- **FR-025**: The client address MUST be the peer's address, unless the peer is inside
  `trusted_proxies`, in which case it is the rightmost `X-Forwarded-For` address not itself
  inside `trusted_proxies`. From an untrusted peer, forwarded headers MUST be ignored. A malformed
  forwarded header from a trusted peer MUST be refused with `400` (N3).
- **FR-026**: A `trusted_proxies` entry with an IPv4 prefix shorter than /8 or an IPv6 prefix
  shorter than /16 MUST be fatal at startup and refused at reload, naming the line; there is no
  setting to allow it (issue #24, N3). An IPv4-mapped IPv6 range is judged as the IPv4 range it
  maps.
- **FR-027**: The minter MUST always serve at `/`, with no prefix setting; a sub-path is the
  reverse proxy's job (N22). The OpenAPI description MUST use relative paths only, and the
  operator guide MUST show the prefix strip for Caddy, Traefik and nginx.

**Documentation, kit and tests**

- **FR-028**: The operator guide MUST present native TLS and a reverse proxy as equal choices, with
  a runbook for replacing the TLS certificate, a monitoring section (Komodo's health status from
  `mintmark healthcheck`; Gatus checks for readiness and for `len([BODY].warnings) == 0`), one for reloading configuration and trust files,
  and the "updating the minter after a re-key" runbook revised to use reload and `minter-status`
  (F80, F82). The emergency-stop runbook MUST say that a request already running when
  `revoke --all` lands still finishes, within the total request time (F24). Every "arrives in
  milestone 5" placeholder in the README, operator guide, reference and error messages MUST be
  replaced by the as-built text. The README, `docs/reference/` (configuration, mint API with the new endpoints and
  `429`, the audit event shapes, the new commands) and `CHANGELOG.md` MUST be updated.
- **FR-029**: The local test kit MUST be able to run the minter with native TLS, using a throwaway
  certificate, and its compose file MUST use the `healthcheck`.
- **FR-030**: Tests MUST cover every scenario above, including: no value in any new log, audit
  event, response or command output at every level (N2, N12); a reload never serving a mixed
  state; the rate limits under concurrent load; and the OpenAPI description matching the routes.
- **FR-031**: Issues #24 and #25, the only open issues naming milestone 5 (checked 2026-12-14),
  MUST be closed by the milestone's pull request. Every point of #25 is covered: one package loads
  the key, with `internal/archtest` enforcing it (FR-001); reload keeping the old pair (FR-003);
  equal choices and a certificate runbook (FR-028); Go's own answers under the connection limits
  (FR-006).

### Key Entities

- **Operational configuration** (`mintmark.yaml`): gains meaning for `tls`, `limits` and
  `trusted_proxies`, and is now reloadable in part. Unsigned (F38).
- **TLS pair**: the minter's certificate and private key, the one private key Mintmark code loads
  (N22).
- **Audit event**: one JSON object per mint request made with a valid token, or per
  administrative change (N18, N19), on stdout and in `/data/audit.jsonl`, which is never rotated.
- **Refused attempt**: a request refused before a valid token is accepted, recorded singly or, in
  a flood, as a per-address summary each minute, on stdout and in the capped, rotating
  `/data/attempts.jsonl`.
- **Readiness report**: the `/readyz` body: each check, and the loaded trust files' serial, hashes
  and signers (N14, F82).
- **Client address**: the peer, or the forwarded address from a trusted proxy (N5, N22).

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A renewed certificate is served to new connections within 1 minute of being written,
  with no restart and no failed connection; a broken one never interrupts service.
- **SC-002**: A newly signed policy and `.sops.yaml` are minted to within 1 minute of being
  deployed, with no restart; an invalid one never stops minting under the last valid pair.
- **SC-003**: Under a flood of guessed tokens from one address, a legitimate agent on another
  address keeps minting with no failed request; one token over its limit never slows another
  token.
- **SC-004**: Every mint request made with a valid token produces exactly one audit event, and
  every administrative change one, across 100% of the success and failure paths tested; none carries a value (N2).
- **SC-005**: `/healthz` and `/readyz` each answer in under 50 ms on a developer laptop, polled
  every minute without affecting minting (N16); `mintmark healthcheck` exits within 5 seconds.
- **SC-006**: After a re-key, `minter-status` tells the operator whether the minter is up to date
  in one command, every time.
- **SC-007**: Someone new, starting from the README, runs the kit's minter with native TLS, renews
  its certificate and reloads a new policy, all without a restart, in under 30 minutes.
- **SC-008**: A flood of 100,000 junk-token requests from one address adds no line to
  `/data/audit.jsonl`, at most a few lines a minute to the attempts record, and never more than
  60 MB of attempts files in total.

## Assumptions

- **Milestone 4's behaviour stays** except where a requirement above changes it: the request order
  (route, authenticate, readiness, ...), error shapes, token store and startup checks. The rate
  limits slot into that order before authentication (address limit) and after it (token and
  global limits); the plan fixes the exact order.
- **Values for timeouts and caps are fixed, not configured**: the plan sets them (milestone 4's
  `ReadHeaderTimeout` 5 s, `ReadTimeout` 15 s, `WriteTimeout` 30 s, `IdleTimeout` 60 s,
  `MaxHeaderBytes` 8 KiB are the starting point), sized so 32 secrets mint well inside them. Only
  the three rate limits are settings, as section 6.2 already shows.
- **"Per client address" counts an IPv6 client by its /64**, the block one connection usually
  holds, so a client cannot dodge the limit by choosing a fresh address per guess; IPv4 counts
  each address (research R2). This refines N5's "per client address" without changing it.
- **Rate limits are kept in memory**: a restart resets them. They are counted per minute with a
  standard, well-maintained rate-limiting package rather than hand-written counting.
- **`X-Forwarded-Proto`** is recorded only for logging; the minter builds no absolute URLs, so it
  changes no behaviour.
- **No metrics endpoint** (such as Prometheus) in v1: the product spec does not ask for one.
- **Milestone 6 brings** `mintmark mint --list-hosts` (F82's client line), which will read
  `GET /v1/hosts` as built here.
- **Milestone 7 brings** the published, signed image and the scheduled image scan.
- Nothing has been deployed, so configuration and data-directory formats may change in place, with
  no migration.
- **Idle memory (N23)** is checked by milestone 4's test; this milestone's additions are expected
  to stay inside it. If the binary's growth makes it fail, that is a product-spec decision then
  (milestone 4 phase 9 review note), not a reason to weaken the test.
- Versions stay at those pinned: SOPS 3.13.3, age 1.4.0, Go as in `go.mod`.
