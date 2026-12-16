# Implementation Plan: Release ready

**Branch**: `claude/project-thread-c6qsy3` | **Date**: 2026-12-16 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/006-release-ready/spec.md`

## Summary

Make Mintmark releasable and documented, ending with `v0.1.0` released privately as a
pre-release. A tag on `main` runs GoReleaser: six platform binaries, `.deb`/`.rpm`, SBOMs, a
checksums file signed keylessly with cosign, and the minter's image for amd64 and arm64 under its
exact version only, signed and with a signed SBOM attestation. Everything is created as a draft,
checked by the workflow itself, then published (research R7). A composite GitHub Action verifies
a repository with one step. Weekly jobs turn a reachable Go vulnerability or a fixable High or
Critical image finding into an issue. The docs are restructured around a day-1 path and an
*If this happens* index, the product spec is frozen into `docs/history/`, and the promised skill,
integration examples and SOPS runbook are written. Three small features (#11, #40, #41) and a
`version` command are the only code changes to the product.

## Technical Context

**Language/Version**: Go (go.mod `go 1.26.0`, `toolchain go1.27.5`); Bash for the Action and scripts

**Primary Dependencies**: no new Go modules. Release tooling, all pinned by version and checksum or
commit: GoReleaser v2 (with nFPM and Syft), cosign v3, Grype, gitleaks, `sigstore/cosign-installer`,
`docker/setup-buildx-action`, `docker/setup-qemu-action`, `docker/login-action`

**Storage**: files only (host ledger JSON gains no fields; #40 removes items)

**Testing**: `go test ./...` (with `-short` for quick runs), `internal/archtest` for repository rules,
a local `goreleaser release --snapshot --clean` for the release config, the test kit loop

**Target Platform**: binaries for Linux, macOS, Windows on amd64 and arm64; image linux/amd64 and
linux/arm64; the Action on Linux and macOS runners

**Project Type**: CLI and service (one binary), plus release engineering and documentation

**Performance Goals**: release run under 20 minutes; weekly jobs under 5 minutes together; mint's
#41 pre-check under 1 s for 1,000 receipts

**Constraints**: GitHub Actions minutes cost the operator money: release jobs run only on tags, run
everything locally first, push once per round; required checks `image`, `test`, `build`,
`vulncheck` keep their names; the minter's idle memory budget (N23) is unchanged

**Scale/Scope**: about 20 new or rewritten documents, 4 workflows touched or added, 4 small code
changes

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Principle | Check | Result |
|---|---|---|
| I. Blind by construction | No code reads a key. Signing is cosign in CI with keyless identity, outside Mintmark. The image gains no tool (clarify Q1). The Action and install steps handle no private key. `version` prints build facts only. | Pass |
| II. Trust only from the operator | Release trust is the release workflow's identity, pinned in the Action and guides; it does not touch receipt or policy trust. `verify --staged` keeps reading trusted keys from the base, never the change. #41 reads receipts only to refuse, never to trust. | Pass |
| III. Reject, never repair | `--staged` refuses unmerged entries; the Action refuses an unknown platform, a shallow clone, a bad signature; #41 refuses. | Pass |
| IV. Promises are tested | Each code change gets a test shown to fail without it; leak checks cover `version`, `--staged` and the #41 refusal; the release config is exercised by a local snapshot and by the workflow's own post-release checks. | Pass |
| V. Focused on one job | Every addition is in product spec section 13/N10/N26/F56 or an issue; the version command, `--staged`, #40 and #41 enter the product spec's revision history before it freezes (FR-014). No new Go dependency. The minter still makes no outbound call. | Pass |
| VI. Product spec is source of truth | Amended in this milestone (FR-031): from the freeze, `how-it-works.md` and `reference/` are the source of truth. Until phase 2's freeze commit, the product spec still governs, and FR-014's entry lands first. | Pass, with the planned amendment |

Post-design re-check: unchanged. One deviation from the spec text is proposed for the operator
(FR-007 built-in checksums, below), and one is made (badges at 1.0, R15); neither weakens a
principle.

## Open decision for the operator

**FR-007: should the Action carry a built-in list of release checksums?** The spec says yes. The
plan recommends checking the release's keyless signature instead, pinned to this repository's
release workflow (research R8): equally strong against a tampered download, and no second commit
after every release. The plan is written for the recommendation; if the operator keeps built-in
checksums, Phase 1 adds a `action/checksums/` file and a release step that opens a pull request
updating it.

## Project Structure

### Documentation (this feature)

```text
specs/006-release-ready/
├── plan.md, research.md, data-model.md, quickstart.md
├── contracts/
│   ├── version.md            mintmark version / --version
│   ├── release.md            what a release publishes, names, signatures, the workflow's gates
│   ├── action.md             action.yml inputs, outputs, behaviour, failures
│   ├── security-issues.md    the weekly jobs' issues
│   ├── verify-staged.md      verify --staged
│   ├── ledger-and-mint.md    #40 (pending acceptance dropped), #41 (mint refuses an identity)
│   └── docs-layout.md        the documentation tree, day-1 path, If this happens index, link rules
└── tasks.md                  (speckit-tasks)
```

### Source code and repository (changes)

```text
cmd/mintmark/            version.go (new), main.go (--version), verify.go (--staged), mint.go (#41)
internal/version/        new: build facts from -ldflags or debug.ReadBuildInfo
internal/gitread/        index reading for --staged
internal/verify/         staged tree loader
internal/render/, internal/ledger/   #40 drop of unused pending acceptances
internal/client/ or cmd  #41 identity pre-check (reads receipts from the checkout)
internal/archtest/       runbook-reference check (FR-042), moved paths, new filters, new workflows pinned
.goreleaser.yaml         new
Dockerfile               shared hardened stage + release target
action.yml               new composite Action
.github/workflows/       ci.yml (weekly govulncheck issue), release.yml (new), image-scan.yml (new)
.github/ISSUE_TEMPLATE/, .github/pull_request_template.md   new
renovate.json            vulnerabilityAlerts, OSV, new tool versions
scripts/install-tools.sh goreleaser, cosign, grype, gitleaks (opt-in flags; tests do not need them)
skills/mintmark/SKILL.md new
examples/integration/    new
docs/                    getting-started.md, install/*, how-it-works.md, releasing.md,
                         upgrading-sops.md, operator-guide.md (runbooks + If this happens),
                         reference/ (numbers removed; version, staged, ledger, mint updated),
                         history/ (product-spec-v1.md, README.md, specs/)
README.md, AGENTS.md, CONTRIBUTING.md, CHANGELOG.md, .specify/memory/constitution.md
```

**Structure Decision**: one Go module and one binary, as today. Release engineering lives at the
repository root (`.goreleaser.yaml`, `action.yml`) and in `.github/`, where the tools expect it.

## Build phases (stop and push after each; a fresh review per phase)

1. **Release machinery** (FR-001 to FR-013): `internal/version` and the command; Dockerfile split;
   `.goreleaser.yaml`; `release.yml` (tag gate, GoReleaser draft, image sign and attest,
   self-check, publish as pre-release); `action.yml`; weekly govulncheck issue; `image-scan.yml`;
   Renovate; `docs/releasing.md`; close #9. Proven locally with `goreleaser release --snapshot`,
   a local image build of the release target, and the Action's script run against a snapshot.
   The real release workflow first runs at the `v0.1.0` tag in phase 5.
2. **Documentation** (FR-014 to FR-021, FR-040 to FR-043): the product spec's final revision entry,
   then the freeze move; `how-it-works.md`; README; `getting-started.md`; `install/*`; operator
   guide to runbooks with the *If this happens* index; numbers out of reference and guide; error
   messages naming their runbook, with the test.
3. **Promised pieces** (FR-022 to FR-025): the skill (F57 test by a fresh agent in the phase
   review); `examples/integration/`; `upgrading-sops.md`; CONTRIBUTING; templates.
4. **Small features** (FR-026 to FR-029): `--staged`, #40, #41, each with a test shown to fail
   without it; reference and guide updated.
5. **Tidy and release** (FR-030 to FR-039): AGENTS.md; constitution amendment; `specs/` to
   `docs/history/specs/`; gitleaks scan and verdicts; final doc pass against the binary; the
   milestone's pull request; then, with the operator's go-ahead, tag `v0.1.0`, watch the release,
   follow every install guide against it, and file the *At 1.0* issue.

The operator's repository settings (immutable releases, a `v*` tag ruleset, package Actions access
for the infra repository, the read-only token) are steps for the operator, written in
`docs/releasing.md` and the install guides; the build thread cannot change settings.

## Complexity Tracking

| Addition | Why needed | Simpler alternative rejected because |
|---|---|---|
| Draft-then-publish release with a self-check job | A part-failed run must never look like a complete release (spec edge case) | Publishing directly leaves a half-signed release that immutability then freezes |
| Grype as a pinned binary rather than a scan action | Avoid mutable third-party action code in a job with write access to issues | The mainstream scan actions were the vector in the 2026 Trivy compromise |
