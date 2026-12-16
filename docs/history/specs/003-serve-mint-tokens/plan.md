# Implementation Plan: `mintmark serve`, minting with tokens

**Branch**: `claude/project-thread-xzcb2z` | **Date**: 2026-12-14 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/003-serve-mint-tokens/spec.md`

## Summary

Milestone 4 brings the minter. `mintmark serve` loads `mintmark.yaml`, its signing key, and the
operator-signed policy and `.sops.yaml` through milestone 3's own checks plus F86's order and
hash rules, and stays up but not ready until all of that holds. `POST /v1/mint` authenticates a
bearer token, validates the request as strictly as section 5.2 says, generates each value with
`crypto/rand`, encrypts each one-line dotenv file in-process with SOPS to the host's recipients,
checks the output with the verifier's own parser, signs a receipt per file with `ssh-keygen`, and
returns the files. Tokens are created, listed and revoked from inside the container, against a
JSON store that the running minter rereads on change. F86 also reaches milestone 3's `policy
check`, `verify`, `sign` and `rekey`. The local test kit gains the minter, as a local process and
as a hardened container, and the two runbooks of issue #19 are walked against it.

The approach, from [research.md](research.md): decision record 0001's recipe with recipients only
from the policy and its output parsed back before signing (R1); `ssh-keygen` for signing and key
generation, through `internal/sign` (R2); a flock-guarded JSON token store reread by `stat` on each
request (R3); a serial record in the data directory (R4); a duplicate-key walk before strict
decoding (R5); rejection-sampled generators (R6); a stdlib server with fixed timeouts until
milestone 5 (R7); `prctl` and `setrlimit` first thing (R8); a Debian slim image with Debian's
`ssh-keygen` (R9); `--sops-config`, made safe by F86's hash binding (R10).

## Technical Context

**Language/Version**: Go 1.27.5 (`toolchain` in `go.mod`), unchanged.

**Primary Dependencies**: unchanged set. `github.com/getsops/sops/v3` v3.13.3, now also its root,
`aes`, `stores/dotenv` and `version` packages for encryption (R1; `config` stays, issue #10);
`golang.org/x/sys/unix` (R8); `golang.org/x/crypto/ssh` (public keys, fingerprints);
`go.yaml.in/yaml/v3` (config). Standard library `net/http`, `crypto/rand`, `crypto/subtle`,
`log/slog`, `encoding/json`. No new module.

**External tools at run time**: `ssh-keygen` (the minter's signing and key generation, R2), in the
container image too (R9). The minter runs no `sops` and no `git`.

**Storage**: files in the data directory: `tokens.json`, `token-usage.json`, `policy-state.json`,
`signing_key{,.pub}`, plus milestone 3's `operator_signers`
([contracts/mintmark-config.md](contracts/mintmark-config.md)).

**Testing**: `go test` with the pinned `sops`, `ssh-keygen`, `git`; `testkit.StartServe` runs the
built binary and scans its output for values (R13). Fuzzing for the request and config parsers. A
CI job builds the image and mints through it (R9).

**Target Platform**: Linux (the minter's container, and the kit's local process). The client side
of this milestone is `curl`.

**Project Type**: a network service plus command-line admin commands, in the one binary.

**Performance Goals**: one secret in under 1 s and 32 in under 5 s; start under 1 s; idle under
50 MB (SC-004, N23).

**Constraints**: invariants 1 to 7; no private key opened by Mintmark (R2); strict input (N3);
no value in any log, error or receipt (N2, F8); no outbound network (N7); body at most 16 KiB.

**Scale/Scope**: up to 256 hosts, hundreds of tokens, 32 secrets per request.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design.*

| Principle | How this plan meets it | Pass |
|---|---|---|
| I. Blind by construction | The minter holds age **public** keys only and never decrypts (N1). It never opens its signing key: `ssh-keygen` generates it and signs with it (R2); the supplied key is only `stat`ed. The TLS exception (constitution 3.0.0) is not used in this milestone: `tls:` is refused (R10). Plaintext lives in one request's memory, buffers overwritten (R1, F8); logs carry names and hashes (R7). Values come only from `crypto/rand`; the request has no field that could carry one (F2, R5). | ✅ |
| II. Trust only from the operator | Recipients only from the signed policy or the hash-bound `.sops.yaml` (R1, R10); operator keys only from the data directory `operator-key add` writes; the minter's key is never an operator key (load-time overlap check). F86 stops a restored older policy at the minter and in CI (R4, R12). | ✅ |
| III. Reject, never repair | Duplicate keys, invalid UTF-8, unknown fields, trailing data refused (R5); config and token store parsed strictly and never rewritten when unreadable (R3, R10); `sign`'s two-line rewrite is the signed form the operator asked for, shown before the touch (R12). | ✅ |
| IV. Promises are tested | Each scenario has a named test (FR-026); SOPS compatibility, leaks on every path, fuzzing, private-key watch, non-dumpable check (R8, R13); the image is exercised in CI (R9). | ✅ |
| V. Focused on one job | No new module; no database (R3); the minter runs no `sops` or `git`; milestone 5's features stay out. | ✅ |
| VI. Product spec is the source of truth | F86, F22's refusal, N24, N22 and the TLS exception were changed in the product spec first; R15 lists the two naming details the contracts add. | ✅ |

**Post-design re-check (after Phase 1)**: all pass. `--sops-config` (R10) looked like a new way to
choose recipients; it is not, because F86 binds `.sops.yaml` to the signed policy by hash, and a
test proves a different file leaves the minter not ready.

## Project Structure

### Documentation (this feature)

```text
specs/003-serve-mint-tokens/
├── spec.md
├── plan.md               # this file
├── research.md           # Phase 0
├── data-model.md         # Phase 1
├── quickstart.md         # Phase 1
├── contracts/
│   ├── mint-api.md
│   ├── mintmark-config.md
│   ├── token-commands.md
│   ├── policy-format-changes.md
│   └── test-kit.md
├── checklists/requirements.md
└── tasks.md              # Phase 2, /speckit-tasks
```

### Source Code (repository root)

```text
cmd/mintmark/
└── serve.go, token.go, signingkey.go     # flag parsing and dispatch for the new commands
internal/
├── serve/        # NEW: startup (6.3), loaded trust, readiness, HTTP handlers, serial record (R4, R7, R8, R10)
├── mint/         # NEW: request grammar and validation (R5), generators (R6), render + encrypt (R1), receipt
├── tokens/       # NEW: token grammar, store, flock, usage, constant-time check (R3)
├── config/       # NEW: mintmark.yaml grammar (R10)
├── sign/         # + minter signing (captured stderr, timeout) and key generation (R2)
├── policy/       # + serial, sops_config_sha256, hash check, CheckOrder (R12); a Load used by serve and token
├── operator/     # + sign/rekey set serial and hash (R12)
├── verify/       # + check 8 hash, --base serial order (R12)
├── testkit/      # + StartServe, value scanning of a running minter, minted repos from the real minter
└── archtest/     # + net/http only in internal/serve; crypto/rand only for generation in mint and tokens
Dockerfile                                 # NEW: R9
examples/local/   # setup.sh grows; minter.sh, compose.yaml (contracts/test-kit.md)
docs/operator-guide.md   # + tokens, emergency stop, signing-key replacement; #19 corrections
docs/reference/   # + mint API, mintmark.yaml, token commands, serve; policy format and test kit updated
```

**Structure Decision**: as milestones 2 and 3: one module, one binary, one concern per package.
`mint` knows nothing of HTTP or tokens, so it is tested directly and fuzzed; `serve` composes
`config`, `policy`, `tokens`, `mint` and `sign`. `internal/sign` stays the only package that runs
`ssh-keygen`.

## Phases of work (for /speckit-tasks)

1. **Setup**: `Dockerfile` and its CI job skeleton; `testkit.StartServe`; Renovate rules for the
   base images.
2. **Foundations**: `config` grammar; policy `serial` and `sops_config_sha256` with hash check
   (every reader) and `CheckOrder`; `sign` minter signing and key generation; `mint` request
   grammar and generators, fuzzed.
3. **User Story 5 (F86)**, first because every later test signs policies: `sign` and `rekey` set
   both keys; `verify` check 8 and `--base` ordering; the test kit and fixtures re-signed.
4. **User Story 4**: `serve` startup, fatal vs not ready, signing key, `/v1/signing-key`,
   `signing-key show`, serial record, N8.
5. **User Story 3**: tokens store and commands, policy-checked hosts, reread on change, usage.
6. **User Story 1**: `POST /v1/mint` end to end, encryption, receipt, SOPS compatibility.
7. **User Story 2**: every refusal, error contract, dry run, headers, leak scans on every path.
8. **User Story 6**: kit's minter (process and compose), image CI job, quickstart, the two runbooks
   walked and fixed (issue #19), new runbooks.
9. **Polish**: architecture test additions; performance checks (SC-004); reference docs, README,
   CHANGELOG; AGENTS.md step 4 (converge, code and security review, quickstart by hand,
   as-built docs).

## Risks

| Risk | Mitigation |
|---|---|
| SOPS's library output drifts from the CLI's | N12 compatibility tests against the pinned CLI on every run; SOPS moves only by runbook (N10) |
| A value leaks through an error path (a SOPS error that quotes input) | SOPS errors are logged by type only, never `%v` of a value-bearing error; every failure path is leak-scanned (R13) |
| `ssh-keygen` missing or different in the image | The image CI job signs and verifies through the image (R9) |
| Token store corruption from concurrent writers | flock plus atomic rename; a test races `create`, `revoke` and a running minter (R3) |
| Existing milestone 3 policies stop parsing (F86) | Expected, pre-v1; the error names the fix (`mintmark sign`) |
| The milestone is large | Phases follow the user stories; tokens are their own phase (R14) |

## Complexity Tracking

No constitution violations to justify.
