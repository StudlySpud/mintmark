---

description: "Tasks for milestone 7: release ready"
---

# Tasks: Release ready

**Input**: Design documents from `specs/006-release-ready/`

**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md),
[data-model.md](data-model.md), [contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: Required for every code change (constitution principle IV). Write the test first and
see it fail before the change; name it after the requirement, e.g. `TestVersion_FR001_DevelBuild`,
`TestMint_FR029_IdentityExistsRefused`. Release engineering and documents are checked by
`internal/archtest` tests, a local GoReleaser snapshot and walk-throughs, as each task says.

**Organization**: by the plan's five build phases (plan, *Build phases*), each ending at a stop for
review. Stories: US1 release, US2 version, US3 Action, US4 weekly checks, US5 install and day-1
path, US6 how it works and history, US7 skill and examples, US8 small features, US9 tidy and
release.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency on an unfinished task)
- **[Story]**: the user story the task serves (as in [spec.md](spec.md))

## Rules that apply to every task

- No real secret, key or token is committed; tests make throwaway ones at run time.
- No Mintmark code handles a private key; signing in release jobs is cosign's, outside Mintmark.
- No value appears in any output; new outputs (`version`, `--staged`, the #40 line, the #41
  refusal) go through `testkit.Run` leak scans.
- No file names the operator; write "the operator" or "the maintainer" (FR-038).
- Every tool and action is pinned (version and checksum, or commit); `internal/archtest` checks it.
- `go build ./...`, `go vet ./...` and `go test ./...` pass at the end of every task.
- Each phase ends at a checkpoint: full suite locally, then **one push** for the phase, CI green,
  bites shown for new tests, commit range reported, stop for the phase review. No intermediate
  pushes (Actions minutes cost the operator money).
- CHANGELOG *Unreleased* gets one line per change to the software (FR-039).

---

## Phase 1: Release machinery (US1, US2, US3, US4)

**Goal**: a tag can produce a complete, signed, checked release; CI can verify in one step; the
weekly jobs raise issues. **Independent test**: [quickstart](quickstart.md) sections 1 to 4.

### Product spec first (constitution VI still governs until phase 2's freeze)

- [x] T001 Add the product spec's milestone 7 revision entry (section 17) and amend N26 (image is not a CI tool; the Action and binary recipe instead), F14 (`--staged`), F73 (#40), the mint client steps (#41), `mintmark version`, 0.x versioning, in docs/product-spec.md (FR-014, clarify Q1 to Q3)

### US2: version

- [x] T002 [P] [US2] Tests for contracts/version.md (release ldflags, `go install` module version, devel build, `--json`, extra args exit 2, leak scan) in internal/version/version_test.go and cmd/mintmark/version_test.go
- [x] T003 [US2] Implement internal/version/version.go per data-model.md *Version information* (version, commit, date, go, platform) and cmd/mintmark/version.go plus `--version` in cmd/mintmark/main.go; help text; reference page docs/reference/version.md (FR-001)

### US1: the release

- [x] T004 [P] Add `--release-tools` to scripts/install-tools.sh: GoReleaser, cosign, Trivy and gitleaks at pinned versions with SHA-256 sums (and Trivy's/cosign's release signature check), with `# renovate:` comments; update scripts/update-tool-sums.sh; keep the default install unchanged so tests need none of them (research R1, R9, R14)
- [x] T005 [US1] Split Dockerfile into a shared hardened stage, the source-build final target (unchanged behaviour for CI's image job and the kit) and a `release` target copying the platform's release binary, adding no Git or other tool (FR-005, FR-006; research R6); archtest keeps the hardening checks for both targets in internal/archtest/
- [x] T006 [US1] Write .goreleaser.yaml: builds (6 targets, CGO off, -trimpath, empty build ID, ldflags from T003, commit-time mod_timestamp), archives per data-model.md *Release.archives*, nFPM .deb/.rpm, Syft SBOMs, checksums.txt, cosign v3 `sign-blob --bundle` on checksums.txt, multi-platform image from the `release` target tagged only `vX.Y.Z`, release as draft, pre-release below 1.0.0, with notes from the CHANGELOG section (FR-002 to FR-005; research R1 to R4, R7; check keys against the pinned GoReleaser's docs in its repository)
- [x] T007 [US1] Write .github/workflows/release.yml per contracts/release.md: tag gate (semver regex, ancestor of origin/main), goreleaser (draft), sign-image (cosign sign + SBOM attestation by digest), check (verify-blob with the pinned identity, sha256 check, cosign verify and verify-attestation, run `version`), publish (undraft, prerelease below 1.0.0); least permissions per job; all actions pinned by commit (FR-002, FR-003, FR-005, FR-012)
- [x] T008 [US1] Archtest: release.yml and image-scan.yml actions pinned, permissions per job, release jobs run only on `v*` tags; the CI path filters still cover every path (internal/archtest/workflows_test.go)
- [x] T009 [US1] Local proof: `goreleaser check` and `goreleaser release --snapshot --clean --skip=publish,sign`; every artefact present; the snapshot binary's `version`; a second build of linux/amd64 is byte-identical (FR-004); the `release` image target builds for both platforms from dist/ and passes the hardening checks (quickstart section 2); record results in the phase report

### US3: the Action

- [x] T010 [P] [US3] Test harness for the Action's script (good archive passes; flipped byte, missing or foreign-identity bundle, shallow clone, all-zero `before`, short base name, bad version string, unsupported platform each refused with the contract's message; token never echoed) as a Go test in internal/archtest/action_test.go that runs the Action's script against a local snapshot
- [x] T011 [US3] Write action.yml (composite) and its script per contracts/action.md and data-model.md *The Action* inputs; cosign-installer pinned; `gh release download` with `token`; identity regexp shared with contracts/release.md (FR-007)

### US4: weekly checks and Renovate

- [x] T012 [P] [US4] Scheduled govulncheck issue step in .github/workflows/ci.yml `vulncheck` job per contracts/security-issues.md (code) and data-model.md *Security issue* (title, label, one open per kind) (FR-008); issue logic in a small script with a dry-run mode tested locally from fixture JSON
- [x] T013 [P] [US4] .github/workflows/image-scan.yml per contracts/security-issues.md (image): newest release tag, pinned Trivy binary, `--ignore-unfixed --severity HIGH,CRITICAL`, issue open/comment/close, fail without touching issues on errors or no release, per data-model.md *Security issue* (FR-009)
- [x] T014 [P] [US4] renovate.json: `vulnerabilityAlerts` (label `security`, no automerge), `osvVulnerabilityAlerts: true`, new tool versions matched (FR-010; research R10)

### Docs and housekeeping for phase 1

- [x] T015 [US1] docs/releasing.md: cutting a release, the partial-failure rule (research R7), rebuilding a binary to compare, checking signatures (contracts/release.md), when to release (security PR with reachable govulncheck finding, or an image-scan issue: soon; else the operator's choice), and the operator's repository settings (immutable releases, `v*` tag ruleset) (FR-011)
- [x] T016a **Operator step, at the phase 1 stop**: turn on Dependabot alerts for the repository so Renovate's security pull requests get the advisory (Settings, Advanced Security). The build thread checks GitHub's current docs, writes the click-by-click steps with the expected result into the phase report, and asks the operator then. The thread creates the `security` label itself if its access allows, otherwise adds that step too
- [x] T016 CHANGELOG lines; close issue #9 with a note (FR-013); phase 1 checkpoint (full suite, one push, CI green, report range, stop for review)

---

## Phase 2: Documentation (US5, US6)

**Goal**: day 1 is short and the depth is findable. **Independent test**: quickstart section 5.

- [X] T017 [US6] Freeze: move docs/product-spec.md to docs/history/product-spec-v1.md with the banner; docs/history/README.md (how Mintmark was built); fix every link (FR-015)
- [X] T018 [P] Archtest link rules 1 to 6 of contracts/docs-layout.md (runbook index coverage, runbook references in code, no requirement numbers or old-spec links outside history, relative links resolve, "Where to go next" sections) in internal/archtest/docs_test.go; see them fail before T019 to T025
- [X] T019 [US6] docs/how-it-works.md, as built and in present tense, from code and reference (FR-016)
- [X] T020 [US6] Remove requirement numbers from docs/reference/ and docs/operator-guide.md, keeping the meaning (FR-020)
- [X] T021 [US5] Operator guide: runbooks only, opening with the *If this happens* index keyed by symptom, CI failure, refusal and error message (FR-019, FR-041); setup material moves to install guides
- [X] T022 [US5] Errors and refusals that have a runbook name it via one helper (`docs/operator-guide.md, "<heading>"`), audited across cmd/ and internal/ (FR-042); tests updated for new messages
- [X] T023 [P] [US5] docs/install/workstation.md, ci.md (the Action, plus the other-CI recipe: download, verify signature and checksum, `verify --base`), minter.md, deploy-host.md, each ending in "Where to go next" and with no step that pipes a download into a shell (FR-018, FR-021, FR-043, contracts/docs-layout.md)
- [X] T024 [P] [US5] docs/install/agent.md: preload in a cloud agent environment (setup script with pinned download and checks, read-only token while private, `MINTMARK_TOKEN` as an environment secret, the minter's host in the network allowlist), and the command versus the API; ends in "Where to go next" (FR-018, FR-043)
- [X] T025 [US5] docs/getting-started.md, the day-1 path (FR-040, research R16), and the README restructure (about 120 lines, Try it in ten minutes, Get started table, docs map, Versions note for 0.x; no badges until 1.0) (FR-017, FR-043)
- [X] T026 Walk docs/getting-started.md on a fresh kit with a timer (SC-012); phase 2 checkpoint

---

## Phase 3: Promised pieces (US7)

**Goal**: an agent can add an app; an integrator can copy the examples. **Independent test**:
quickstart section 6.

- [X] T027 [P] [US7] skills/mintmark/SKILL.md covering every point of F56 (now in docs/history/product-spec-v1.md), in the Agent Skills format, telling agents to use `mintmark mint` and never the API (FR-022); archtest checks its front matter and links
- [X] T028 [P] [US7] examples/integration/: CI workflow using the Action, CODEOWNERS, .gitattributes, .gitignore, Komodo stack, plain deploy script, pre-commit hook (`verify --staged --base HEAD`, enabled in phase 4), each with a header saying where it goes and what to change (FR-023, FR-027)
- [X] T029 [P] [US7] docs/upgrading-sops.md (FR-024); dry-run it against the current version
- [X] T030 [P] [US7] CONTRIBUTING.md, .github/ISSUE_TEMPLATE/ (bug, feature, config.yml with blank issues off and a private-security link), .github/pull_request_template.md (FR-025)
- [X] T031 [US7] Scratch-repository check of the examples (quickstart section 6); phase 3 checkpoint. The phase review runs the F57 agent test (SC-009)

---

## Phase 4: Small features (US8)

**Goal**: #11, #40, #41. **Independent test**: quickstart section 7.

- [x] T032 [P] [US8] Tests for contracts/verify-staged.md: edited-after-add, unmerged index, no commits with `--base HEAD`, combinations refused, every check in staged mode (internal/verify/, internal/gitread/, cmd/mintmark/)
- [x] T033 [US8] Implement index reading in internal/gitread/ and the staged tree in internal/verify/; `--staged` flag; docs/reference/verify.md (FR-026)
- [x] T034 [P] [US8] Tests for contracts/ledger-and-mint.md #40 (dropped when absent, dropped when other content, kept outside scope, used when matching; render has no dry run) per data-model.md *Pending hand acceptance*
- [x] T035 [US8] Implement the drop in internal/render/ and internal/ledger/; summary and JSON; docs/reference/render.md and ledger-format.md (FR-028)
- [x] T036 [P] [US8] Tests for contracts/ledger-and-mint.md #41 (moved secret collides, `--replace` of that file passes, unparseable receipt ignored, nothing sent on refusal, 1,000 receipts under 1 s) per data-model.md *Secret identity*
- [x] T037 [US8] Implement the pre-check in the mint client; docs/reference/mint-client.md; the guide's runbook names the refusal (FR-029)
- [x] T038 [US8] Enable the pre-commit example from T028; CHANGELOG; phase 4 checkpoint

---

## Phase 5: Tidy and release (US9)

**Goal**: the repository is tidy, the release is proven. **Independent test**: quickstart section 8.

- [ ] T039 [US9] Rewrite AGENTS.md short (build and test, invariants, rules for changes); CLAUDE.md only imports it (FR-030). It names docs/how-it-works.md and docs/reference/ as the source of truth, never the frozen product spec (Phase 2 review Info)
- [ ] T040 [US9] Amend .specify/memory/constitution.md principle VI (source of truth: how-it-works and reference), version raised, reason stated (FR-031)
- [ ] T041 [US9] Move specs/ to docs/history/specs/ (this spec included); CI filters (`docs/history/**` skipped), archtest paths and links in the same commit (FR-032, research R15)
- [ ] T042 [US9] gitleaks over the full history with the pinned binary; record path, commit, rule and verdict per match (never the matched text) in docs/history/specs/006-release-ready/secret-scan.md; stop if any real secret (FR-033)
- [ ] T043 [US9] Final pass of every document against the built binary: commands, flags, outputs, paths (FR-034)
- [ ] T044 Finish (FR-037 checked throughout; CI failure detection was proven in milestone 4, so no failing draft pull request unless the operator asks): `/speckit-converge` and its tasks; `/code-review` and `/security-review` on the branch with a regression test per confirmed finding; walk quickstart.md; CHANGELOG `Unreleased` ready to become 0.1.0
- [ ] T045 Milestone pull request into `main` once CI passes (the operator merges); file the *At 1.0* checklist issue from the proposal's section 9 plus badges (FR-036)
- [ ] T045a **Operator step, after the merge and before the tag**: turn on immutable releases, and add a tag ruleset so only the repository admin can create, move or delete `v*` tags. The build thread checks GitHub's current docs, gives click-by-click steps with the expected result (also kept in docs/releasing.md); and asks the operator to run the Image scan workflow once by hand on main, which must end green (docs/releasing.md, *Before the first release*). It asks the operator and waits for confirmation before T046
- [ ] T046 [US9] After merge and **the operator's go-ahead**: CHANGELOG section `0.1.0`, tag `v0.1.0` on main, watch release.yml, confirm the pre-release and image (US1 scenarios), apply the partial-failure rule if needed (FR-035)
- [ ] T047 [US9] Follow every docs/install/*.md word for word in a clean container against v0.1.0 (SC-003, SC-007), using the read-only token path from T047a where a guide needs it; any fix goes in a follow-up pull request and, if user-facing, v0.1.1 (FR-035)

---

- [ ] T047a **Operator steps, once v0.1.0 exists, for the infrastructure trial**: (1) on the image package, under *Manage Actions access*, give the infrastructure repository read access; (2) in Actions settings, *Access*, allow repositories owned by the operator's account to use this repository's Action; (3) create the fine-grained, read-only token (this repository only, contents read, an expiry date), to be stored in the infrastructure repository and listed with its expiry there. Click-by-click steps with expected results, checked against GitHub's current docs, are given to the operator at that point and kept in docs/install/ci.md and docs/install/minter.md; the thread waits for confirmation, then completes T047

## Operator steps at a glance

| Task | When | What |
|---|---|---|
| T016a | Phase 1 stop | Dependabot alerts on |
| T045a | After the M7 merge, before tagging | Immutable releases; `v*` tag ruleset |
| T047a | After v0.1.0 is released | Package access for infra CI; Action access for own repos; read-only token |

## Dependencies and order

- T001 first (product spec governs until T017). T003 before T006 (ldflags names). T005 before T006.
  T006 before T007, T009. T011 after T007's identity is fixed.
- Phase 2 needs phase 1 (install guides cite the release and Action). T018 before T019 to T025.
- Phase 3 needs phase 2's layout. Phase 4 is independent code but stops after phase 3 per the
  review rhythm. Phase 5 needs all.
- T046 needs the merged milestone pull request and the operator's go-ahead.

### Parallel examples

```text
Phase 1: T002, T004, T010, T012, T013, T014 together
Phase 2: T023, T024 together after T021
Phase 3: T027, T028, T029, T030 together
Phase 4: T032, T034, T036 together
```

## Implementation strategy

1. Phase 1 alone gives a releasable tool; its review checks the release config before any tag.
2. Phases 2 and 3 make it learnable; the day-1 walk and the F57 agent test are the proof.
3. Phase 4 closes the review gaps; phase 5 proves it end to end with `v0.1.0`.

### Suggested review points for the operator

- After phase 1: the release design and the repository settings to switch on.
- After phase 2: read the README and getting-started.md as a newcomer would.
- Before the tag: the milestone pull request.

## Phase 6: Convergence

- [x] T048 Trim README.md to about 130 lines (136 found): Security, Contributing and License as one short section per SC-005 (partial)
