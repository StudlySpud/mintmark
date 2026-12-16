# Implementation Plan: the mint client and the deploy step

**Branch**: `claude/project-thread-v441mb` | **Date**: 2026-12-15 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/005-mint-client-render/spec.md`

## Summary

Milestone 6 completes the loop. Agents mint with `mintmark mint`, which checks its request
locally, treats the minter's answer as untrusted, and writes the files and the secrets index into
the checkout. Each deploy host runs `mintmark render`, the security boundary: under the ledger's
lock it runs `verify`'s history-free checks against the keys pinned on the host, applies the
ledger's rotation and rollback rules, decrypts with `sops`, and writes the `.env` atomically. The
operator pins the minter's key with `mintmark trust add`, approves deletions of forbidden secrets
with a deletion approval that also retires the name on each host (#27, #12), and vouches for a
forbidden file after a copied minter key with a minted-file seal (#28). The local test kit runs
mint, verify, render and compose up.

The approach, from [research.md](research.md): outbound HTTP in one new confined package (R1)
with proxies and a CA flag (R2) and one plain-HTTP rule (R3); the client reuses `verify`'s
single-file checks (R4) and writes everything before renaming anything (R5); indexes are found
by nearest ancestor (R6); `render` runs `verify` in host mode through Git (R7); a strict JSON
ledger under `flock` (R8), keyed by variable name (R9); two new signed kinds, `mintmark-delete/v1`
(R10) and `mintmark-seal-minted/v1` (R11); `sops` once per file, about 20 ms each (R12).

## Technical Context

**Language/Version**: Go 1.27.5 (`toolchain` in `go.mod`), unchanged.

**Primary Dependencies**: none added. Standard library `net/http` (in `internal/client`),
`crypto/x509`; `golang.org/x/sys/unix` (already direct) for `flock`; `golang.org/x/term`
(already direct) for prompts.

**External tools at run time**: `render` and `ledger accept` need `git` and `sops` on the host
(as `verify` needs `git`); the client needs none. The test kit's loop uses `docker compose` where
present.

**Storage**: on hosts, `/var/lib/mintmark/ledger.json` and `ledger.json.lock`; in the integrating
repository, `mintmark.index` per host secrets folder and `.mintmark/deleted/`.

**Testing**: `go test`; `testkit.Mint`, `testkit.Render` and `HostKeys` with leak scans of every
output, the ledger and every file but the `.env`; in-process tests of the ledger rules and lock
with temporary files; fuzzing of the ledger, index, deletion-approval and minted-file-seal
parsers and of the client's response checks; `archtest` for the new confinement rules; the kit's
loop up to `render` in `go test`, and with `compose up` in CI's `image` job.

**Target Platform**: the client on Linux, macOS and Windows; `render`, `ledger` on Linux hosts.

**Project Type**: command-line tools in the one binary.

**Performance Goals**: `render` of 80 files under 15 s (measured ~2 s, R12); `mint` adds under
1 s to the minter's own time; minter idle working memory under 25 MB and total under 80 MB (R15).

**Constraints**: invariants 1 to 7; `render` hands decryption to `sops` and never reads a key
(invariant 2); no value outside the `.env` (invariant 3); the client accepts nothing it has not
checked (N3); trust on hosts only from the pinned files (invariant 7).

**Scale/Scope**: a host of about twenty services with four secrets each; indexes up to 1 MiB.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design.*

| Principle | How this plan meets it | Pass |
|---|---|---|
| I. Blind by construction | The minter gains no code: `render` is a separate role with no path from `serve` (archtest, R1). `render` runs `sops` with no key argument and reads only its plaintext output, held in memory and written only to the `.env` at 0600 (R12); `sops`'s error text is shown only after a check that it holds no value read in the run. The client never receives a value. Leak scans cover every new output and the ledger. | ✅ |
| II. Trust only from the operator | `render` reads trust only from the pinned files and refuses pinned files inside the repository (R7); `.sops.yaml` and the policy count only with a pinned operator signature. Deletion approvals and minted-file seals are operator-signed and checked against base keys in CI and pinned keys on hosts (R10, R11). A minted-file seal is an operator signature, never accepted under a minter key, and vice versa. `trust add` writes a key only after the operator confirms its fingerprint (R13). | ✅ |
| III. Reject, never repair | Strict parsers for the ledger, index, `/v1/signing-key`, deletion approvals and minted-file seals; `MINTMARK_ALLOW_HTTP` only `1`; the client refuses a response failing any check and writes nothing; `render` fails closed on a missing or unreadable ledger. `mintmark index` regenerates a derived file; it never edits a signed one. | ✅ |
| IV. Promises are tested | A test per acceptance scenario; every ledger bypass in US3, #26 and #27 tested both ways; bite-proofs per phase; the quickstart walked by hand. | ✅ |
| V. Focused on one job | Only what section 14 lists for milestone 6 and the six issues folded in. No new dependency; no new endpoint; no retry or caching in the client. | ✅ |
| VI. Product spec is the source of truth | F34, F47, F72, F73, F83 and N23 were changed first (clarifications). The contracts fix only what the product spec leaves to the milestone (file names, namespaces, exit codes, JSON shapes). | ✅ |

**Post-design re-check (after Phase 1)**: all pass. Points examined: the deletion approval's
fixed path makes it impossible to place one where it would be mistaken for a rotation approval;
the ledger's pending "accept by hand" binds the exact new content hash, so it cannot pass a
different change; a minted-file seal must match the receipt it replaces field for field, so it
cannot change a secret's identity or rotation.

## Project Structure

### Documentation (this feature)

```text
specs/005-mint-client-render/
├── spec.md
├── plan.md                 # this file
├── research.md             # Phase 0
├── data-model.md           # Phase 1
├── quickstart.md           # Phase 1
├── contracts/
│   ├── mint-client.md
│   ├── render.md           # with ledger accept and ledger show
│   ├── ledger-format.md
│   ├── index-format.md
│   ├── deletion-approval.md
│   ├── minted-file-seal.md
│   ├── trust-add.md
│   ├── verify-changes.md
│   └── test-kit-changes.md
├── checklists/requirements.md
└── tasks.md                # Phase 2, /speckit-tasks
```

### Source Code (repository root)

```text
cmd/mintmark/
└── mint.go, render.go, ledger.go, index.go (NEW); trust.go (+add); seal.go (+--minted);
    accept.go (+deletion form); status.go and rekeymove.go (+MINTMARK_ALLOW_HTTP, --ca-file)
internal/
├── client/       # NEW: every outbound HTTP call, the plain-HTTP rule, CA and proxy (R1-R3);
│                 #   FetchReadiness moved here from internal/serve
├── index/        # NEW: read, compute, write mintmark.index; nearest-ancestor lookup (R6)
├── ledger/       # NEW: file format, lock, rules (R8, R9, R10)
├── render/       # NEW: the deploy step: verify, ledger, sops decrypt, .env write (R7, R12)
├── deletion/     # NEW: mintmark-delete/v1 parse, build, path (R10)
├── seal/         # + mintmark-seal-minted/v1 (R11)
├── verify/       # + check 11, deletion approvals, minted-file seals, in-memory single-file
│                 #   checks for the client (R4), host mode for render (R7)
├── rotation/     # + minted-file seals as minted secrets; deletion matching
├── operator/     # + accept deletion form, seal --minted, index upkeep in move/edit/rekey,
│                 #   sign for the new kinds
├── sopsrun/      # + decrypt (sops decrypt, dotenv), with stderr filtering
├── serve/        # - status client (moved); perf test limits split (R15)
├── testkit/      # + Mint, Render, HostKeys, fixtures for the new kinds
└── archtest/     # + net/http in internal/client; serve !-> client; render, ledger !-> client, serve
examples/local/            # loop.sh, loop-compose.yaml, setup.sh --loop (R14)
.github/workflows/         # image job runs the loop
docs/operator-guide.md     # deploying with render (Komodo, shell), host setup, ledger runbooks,
                           # deleting and retiring, reusing a name, after a copied key
docs/reference/            # mint-client, render, ledger-format, index-format,
                           # deletion-approval-format; verify, operator-commands, seal-format,
                           # test-kit updated
README.md                  # integration section and Komodo walkthrough, as built
```

**Structure Decision**: five small new packages, each with one job (`client`, `index`, `ledger`,
`render`, and `deletion` for the new file kind), so the outbound-network rule and the host's
boundary code are each in one place `archtest` and reviewers can see.

## Build order (for `/speckit-tasks`)

Each phase ends in a working, tested state, reviewed before the next (the milestone 4 and 5
process). The memory figure (R15) is reported at the end of every phase.

1. **Foundations**: `internal/client` with the plain-HTTP rule, CA and proxies; the status
   commands moved onto it with `MINTMARK_ALLOW_HTTP` (#31, US9); archtest rules; memory test
   split and first measurement (#33).
2. **Secrets index**: `internal/index`, `mintmark index`, check 11, upkeep in `move`, `edit`,
   `rekey` (US5).
3. **The mint client**: request checks, `POST /v1/mint`, response checks through `verify`'s
   in-memory entry point, all-or-nothing write, index creation, `--list-hosts`, `--list-types`,
   `--json`, exit codes (US1).
4. **`trust add`** (US4).
5. **`render` without the ledger's rules**: host-mode verify, scope, `sops` decrypt, duplicates,
   atomic `.env`; the ledger file, lock and `--init-ledger` recording only (US2).
6. **Ledger rules**: identity by name (#26), forbidden changes, downgrade, rollback, approvals,
   `ledger accept`, `ledger show` (US3).
7. **Deletion approvals and retirement**: `mintmark-delete/v1`, `accept`'s deletion form, `verify
   --base`, `sign`, `render`'s retirement (#27, #12, US6).
8. **Minted-file seals**: `seal --minted`, `verify` and `verify --base`, ledger, `sign`, `move`,
   `rekey` (#28, US7).
9. **The loop and finish**: kit `loop.sh`, CI image job, docs and reference, changelog, quickstart
   walk, converge, reviews (US8, FR-035 to FR-037).

The index comes before the client because the client writes it; the ledger's file and lock come
with `render` and its rules after, so each review sees one concern.

## Complexity Tracking

No constitution violation to justify.
