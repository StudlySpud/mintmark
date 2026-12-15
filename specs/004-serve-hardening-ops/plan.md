# Implementation Plan: hardening and operations for `mintmark serve`

**Branch**: `claude/project-thread-djvlkq` | **Date**: 2026-12-14 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/004-serve-hardening-ops/spec.md`

## Summary

Milestone 5 turns milestone 4's minter into one that can be left running. It serves native TLS
and picks up a renewed certificate without a restart; checks its configuration and trust files
every 30 seconds and on `SIGHUP`, applying valid changes and keeping the last good state otherwise;
enforces the three rate limits, a request cap, a connection cap and one timeout budget; answers
`/healthz`, `/readyz` (with a `warnings` list for monitors) and `mintmark healthcheck`; keeps an
audit record that a flood cannot erase; serves the discovery endpoints and an OpenAPI description;
reads the client's address from trusted proxies only; and tells the operator, through
`minter-status` and `rekey --server`, whether the minter has caught up after a re-key.

The approach, from [research.md](research.md): one package loads the TLS pair, served through an
atomic pointer (R1); `golang.org/x/time/rate` buckets, IPv6 grouped by /64 (R2); fixed limits set
as one budget, with `netutil.LimitListener` (R3); a single reload loop over content hashes, with
reference-counted trust (R4); two audit files under one `flock`, with per-minute summaries (R5);
admin commands append their own events, and the minter echoes them to stdout (R6); strict
`X-Forwarded-For` parsing (R7); readiness built from memory and a healthcheck that pins the
configured certificate (R8); a hand-written OpenAPI document held to the code by a test (R9); a
shared status check for `minter-status` and `rekey` (R10).

## Technical Context

**Language/Version**: Go 1.27.5 (`toolchain` in `go.mod`), unchanged.

**Primary Dependencies**: `golang.org/x/time` (rate) and `golang.org/x/net` (`netutil`) move from
indirect to direct; both are Go-team modules already in the build at v0.15.0 and v0.64.0, so no
new module enters it. Standard library `crypto/tls`, `crypto/x509`, `net/netip`, `sync/atomic`,
`embed`. Everything else unchanged.

**External tools at run time**: unchanged (`ssh-keygen` for the minter). `openssl` only for the
test kit's `--tls` option (R12).

**Storage**: the data directory gains `audit.jsonl`, `attempts.jsonl` (+ `.1` to `.5`) and
`audit.lock` ([data-model.md](data-model.md)).

**Testing**: `go test`, with `testkit.StartServe` extended for TLS, `SIGHUP` and reading the audit
files; certificates made with `crypto/x509` in tests; rate-limit tests with an injected clock;
fuzzing of `X-Forwarded-For` parsing and the extended config grammar; the OpenAPI consistency
test; leak scanning extended to the audit files, `/readyz` and `minter-status`. CI's `image` job
also waits for the container to report `healthy`.

**Target Platform**: Linux for the minter; `minter-status` and `rekey --server` run wherever the
operator commands do.

**Project Type**: network service plus command-line tools, in the one binary.

**Performance Goals**: renewal and trust changes in effect within 30 s of being written (SC-001,
SC-002, with margin); health endpoints under 50 ms (SC-005); milestone 4's mint, start-up and
idle-memory goals unchanged.

**Constraints**: invariants 1 to 7; the TLS key loaded only in `internal/tlskey` (invariant 2's
named exception); strict input, the client treating the server's answer as untrusted (N3); no
value anywhere (N2); no outbound network (N7).

**Scale/Scope**: as milestone 4; at most 10,000 tracked client addresses; 32 requests and 256
connections at once.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design.*

| Principle | How this plan meets it | Pass |
|---|---|---|
| I. Blind by construction | The TLS key is the named exception: loaded only by `tls.LoadX509KeyPair` in `internal/tlskey`, mode-checked before it is opened, never logged, change-detected by `stat` so no other code reads it (R1); `archtest` enforces the one package. The healthcheck reads the public certificate only (R8). No new path for a value: audit events, `/readyz`, discovery and `minter-status` carry names, ids, hashes and public facts, checked by leak tests. | ✅ |
| II. Trust only from the operator | A reload runs milestone 4's trust load unchanged: same signatures, F62, F86 serial and hash; a rejected file never replaces the current trust (R4). Recipients still come only from the signed policy and `.sops.yaml`. `minter-status` compares hashes; it never trusts the minter's answer for anything but the report. | ✅ |
| III. Reject, never repair | Too-broad `trusted_proxies` refused (Clarification Q1); malformed forwarded headers refused with `400` (R7); a config reload is all or nothing (R4); `minter-status` parses `/readyz` strictly (R10). | ✅ |
| IV. Promises are tested | Each scenario gets a test (FR-030): mixed-state reload, rate limits under concurrency, flood summaries, rotation, OpenAPI matching, `archtest` for TLS keys, leak scans of every new output. | ✅ |
| V. Focused on one job | Everything here is required by the product spec's milestone 5 or a clarification; no metrics endpoint, no path prefix, no ACME. Two Go-team modules become direct, adding nothing to the build. The minter still makes no outbound connection. | ✅ |
| VI. Product spec is the source of truth | N18, N20, N22 and section 14 were changed first (clarifications Q1, Q4, Q5). The contracts add only the details the product spec leaves to the milestone (event names, JSON shapes, fixed limits). | ✅ |

**Post-design re-check (after Phase 1)**: all pass. Two points examined: the healthcheck's TLS
client accepts only the exact configured certificate (it skips name checks, not trust, R8); and
`/readyz` stays unauthenticated as N14 says, carrying the signer names and hashes F82 already
makes public, plus the audit file's size and fixed warning codes.

## Project Structure

### Documentation (this feature)

```text
specs/004-serve-hardening-ops/
├── spec.md
├── plan.md               # this file
├── research.md           # Phase 0
├── data-model.md         # Phase 1
├── quickstart.md         # Phase 1
├── contracts/
│   ├── mint-api-changes.md
│   ├── mintmark-config-changes.md
│   ├── health-and-status.md
│   ├── audit-log.md
│   └── test-kit-changes.md
├── checklists/requirements.md
└── tasks.md              # Phase 2, /speckit-tasks
```

### Source Code (repository root)

```text
cmd/mintmark/
└── serve.go (+SIGHUP), healthcheck.go (NEW), status.go (NEW: minter-status), rekeymove.go (+--server),
    token.go and operatorkey.go (+audit append)
internal/
├── tlskey/       # NEW: the one package that loads the TLS pair (R1)
├── audit/        # NEW: locked appends, attempts rotation, per-minute summaries (R5)
├── status/       # NEW: the comparison and report shared by minter-status and rekey --server, no network code (R10)
├── clock/        # NEW: the real clock, and a fake one for tests only (archtest keeps it out of product code)
├── serve/        # + limits, client address, reload loop, health, discovery, OpenAPI, admin echo (R2-R9, R11);
│                 #   the healthcheck and readiness-fetch clients too, as net/http is confined here
├── config/       # + trusted_proxies width rule; fixed vs reloadable fields (R4, R7)
├── mint/         # + exported type table (R9)
├── tokens/       # + audit events from the commands (R6)
├── operator/     # + rekey's server check (R10)
├── testkit/      # + TLS, SIGHUP, audit-file readers, StartServe options
└── archtest/     # + TLS-key loading only in internal/tlskey; fake clock only in tests; x/net/netutil only in internal/serve
Dockerfile                 # + HEALTHCHECK
examples/local/            # setup.sh --tls, minter.sh renew|reload, compose healthcheck (R12)
docs/operator-guide.md     # TLS vs proxy, prefix strip, certificate and reload runbooks, monitoring
docs/reference/            # config, mint API, health and status, audit log, test kit
```

**Structure Decision**: three small new packages, each with one job, so the TLS-key exception
and the audit file's locking each live in exactly one place that `archtest` and reviewers can see.

## Build order (for `/speckit-tasks`)

Each phase ends in a working, tested state, reviewed before the next (milestone 4's process):

1. **Foundations**: atomic config and trust pointers with reference counting; the reload loop
   and `SIGHUP`, trust and config reload (US3); `trusted_proxies` width rule.
2. **Audit**: `internal/audit`, the two files, admin-command events and the minter's echo (US5).
3. **Limits**: client address and forwarded headers, rate limits, request and connection caps,
   timeout budget, attempt summaries, `http_error` throttle (US2, US8).
4. **Health**: `/healthz`, `/readyz` with warnings, `mintmark healthcheck`, image `HEALTHCHECK`
   (US4).
5. **Native TLS**: `internal/tlskey`, serving, reload, expiry warnings, healthcheck over TLS,
   kit `--tls` (US1).
6. **Discovery and status**: `/v1/hosts`, `/v1/types`, OpenAPI, `minter-status`, `rekey --server`
   (US6, US7).
7. **Finish**: docs, reference, changelog, quickstart walk, converge, reviews (FR-028 to FR-031).

TLS comes after reload and health because its renewal rides on the reload loop and its
healthcheck on the health endpoint.

## Complexity Tracking

No constitution violation to justify.
