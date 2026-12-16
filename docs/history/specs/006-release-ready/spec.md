# Feature Specification: Release ready

**Feature Branch**: `claude/project-thread-c6qsy3`

**Created**: 2026-12-16

**Status**: Draft

**Input**: Milestone 7 of the product spec (`docs/product-spec.md`, section 14): binaries, signed
image, SBOM, the skill, integration examples and the SOPS upgrade runbook (N10, N11, N21, N26,
F56, section 13), and a final pass over the documentation, checked against the released binary.
Issues folded in: #32 (release process: tags, release workflow, scheduled image scan), #11
(`verify --staged`), #40 (expire a pending hand acceptance), #41 (`mint` and an identity that
already exists), and #9 (closed: the weekly run has run since milestone 2). The operator's
consultation of 2026-12-16 settled the shape of the milestone; its seven decisions are recorded
in the milestone 7 proposal and summarised under *Decisions already made* below. Done when
`v0.1.0` is released privately as a pre-release, installs by following the install guides, the
documentation is restructured and the repository is tidied.

**How to read this spec.** Until this milestone freezes it, the product spec is the source of
truth: where this spec names a requirement (N26, F56, ...), the product spec's text applies and
is not repeated. This milestone also moves that role: from phase 2 on, `docs/how-it-works.md`
(what and why) and `docs/reference/` (exactly how) describe Mintmark, and the product spec is kept
unchanged as a historical record. Changes this milestone makes to behaviour (`mintmark version`,
`verify --staged`, #40, #41) are written into the product spec's revision history *before* it is
frozen, so the frozen record and the as-built documentation agree.

## Decisions already made (operator, 2026-12-16)

1. After the freeze, `docs/how-it-works.md` plus `docs/reference/` are the source of truth;
   future features get a feature spec written against those two, which updates them when it
   merges.
2. `v0.1.0` while the repository is private, trialled on the operator's own infrastructure;
   `v0.2.0` and up for fixes; `v1.0.0` and going public together, later. No release-candidate
   tags. 0.x releases are marked *pre-release*.
3. Trial access while private: the image through the existing registry login; the
   infrastructure repository's CI through the package's Actions access setting; a fine-grained,
   read-only token for release downloads and the GitHub Action (the Action takes an optional
   `token` input that public users leave unset).
4. Keyless signatures and an SBOM from `v0.1.0`; the repository and workflow names in the public
   transparency log are accepted. The Git host's own provenance attestations wait for `v1.0.0`.
5. A ready-made GitHub Action (`action.yml`) that checks the checksum and the signature.
6. `specs/` moves to `docs/history/specs/` at the end of this milestone (this spec included);
   `.specify/` and `.claude/skills/` stay until 1.0; AGENTS.md is rewritten short; a short
   CONTRIBUTING is added; no code of conduct, documentation site or install script.
7. Five phases, in order: release machinery, documentation, promised pieces, small features,
   tidy and release. Integration on the operator's infrastructure and going public are not part
   of this milestone.

## Clarifications

### Session 2026-12-16

- Q: Should the minter's published image also run `mintmark verify` in CI, as N26 promised, when
  `verify` needs Git and the image deliberately has none? → A: No. The promise is dropped and the
  minter's image stays the minter only. GitHub Actions uses the Action; any other CI system
  downloads the release binary and checks its checksum and signature with a short documented
  recipe. CI verification stays fully supported either way. Product spec N26 is revised in the
  pre-freeze revision entry.
- Q: Should the CI Action check downloads by signature alone, or also a built-in checksum list
  (plan)? → A: Signature check only, pinned to this repository's release workflow.
- Q: When an agent mints a secret whose identity (`minted_for`, name) already exists in the
  checkout, should `mintmark mint` refuse or warn (#41)? → A: Refuse before contacting the minter,
  naming the existing file and the fix (a new name mapped in compose, per the operator guide).
  `--replace` is unaffected.
- Q: The code does not build for Windows (it relies on Unix file locking and permission checks).
  Ship v0.1.0 for Linux and macOS only? → A: Yes. Windows users run it under WSL; native Windows
  support is a later issue. Product spec N26 is revised to match.
- Q: When should a pending hand acceptance in the host ledger stop counting if it is never used
  (#40)? → A: The next render whose scope covers that secret and does not find the accepted
  content drops it. No time-based expiry.
- Operator direction for the documentation (not a question): day 1 must be simple, frictionless
  and quick to learn, with all the safety and contingency depth there to fall back on, because
  that depth is what makes it trustworthy. The guides and the links between them shape this: a
  fast onboarding path covering only the everyday flow, and every "in this scenario" runbook and
  reference findable at the moment it is needed, never front-loaded (FR-040 to FR-043).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The operator cuts a release by pushing a tag (Priority: P1)

The operator updates the changelog, tags `v0.1.0` on `main` and pushes the tag. Without any
further step, a release appears on the Git host marked as a pre-release: binaries for each
supported platform, a checksums file, a signature over it, an SBOM, `.deb` and `.rpm` packages,
and release notes taken from the changelog. The minter's image appears in the registry under the
exact version tag only, signed and with an SBOM. `docs/releasing.md` lists the steps, and says
when a release should happen out of turn.

**Why this priority**: Nothing else in the milestone can be checked against a released binary
until a release exists. It is also the piece the operator's infrastructure trial depends on.

**Independent Test**: Build a local snapshot release with no publishing and confirm every
artefact is produced and reports its version; after the real tag, confirm the release page,
the image tag and both signatures check out with the commands the install guides give.

**Acceptance Scenarios**:

1. **Given** a tag `v0.1.0` pushed to `main`, **When** the release workflow finishes, **Then** the
   release holds an archive for each of Linux and macOS on amd64 and arm64, a checksums
   file covering every artefact, a signature and certificate for that file, an SBOM, `.deb` and
   `.rpm` packages, and notes from the changelog's section for that version, and is marked
   pre-release.
2. **Given** the release, **When** anyone lists the image's tags, **Then** only `v0.1.0` exists for
   it: no `latest`, `0`, `0.1` or other floating tag (N21), and the image's signature and SBOM
   can be checked against the release workflow's identity.
3. **Given** the same commit and the documented build settings, **When** a maintainer rebuilds a
   binary, **Then** it is byte-for-byte identical to the released one.
4. **Given** a tag that is not a semantic version, or a tag not on `main`, **When** it is pushed,
   **Then** nothing is published.

---

### User Story 2 - Anyone checks which version they are running (Priority: P1)

A person or agent runs `mintmark version` (or `mintmark --version`) and sees the version, the
commit it was built from and the build date. A build from source without release settings says
so plainly rather than inventing a version.

**Why this priority**: Install checks, bug reports and the install guides all depend on it, and
it is the first thing a release is checked with.

**Independent Test**: Run both forms on a released binary, a `go install` build and a plain
`go build`, and compare the output with the tag and commit.

**Acceptance Scenarios**:

1. **Given** the released binary, **When** `mintmark version` runs, **Then** it prints the version
   (`v0.1.0`), the full commit and the build date, and exits 0.
2. **Given** a `go install ...@v0.1.0` build, **When** `mintmark version` runs, **Then** it prints
   `v0.1.0`, and `unknown` for the commit and date, which Go does not record for a module install.
3. **Given** a local build with no version information, **When** `mintmark version` runs, **Then**
   it prints the version Go derived from the checkout (a tag or pseudo-version) or `devel`, and
   whatever commit Go recorded, never a made-up number.
4. **Given** `--json`, **Then** the same facts are printed as one JSON object.

---

### User Story 3 - A repository's CI checks secrets with one step (Priority: P1)

A maintainer of an integrating repository adds one step that uses the Mintmark Action at a
pinned commit, naming a version. The Action downloads exactly that release, checks its signature
against the release workflow's identity and its checksum against the signed checksums file, fetches enough history, and runs `mintmark verify --base` against the right base ref.
While the Mintmark repository is private, the step passes a read-only token; once public, it
needs none.

**Why this priority**: CI is where most changes are checked (F59). Today every integrator
assembles that step by hand and can fall into the ambiguous-ref trap milestone 6 fixed.

**Independent Test**: In a scratch repository, run the Action on a pull request that adds a good
secret (passes) and one that alters a forbidden secret (fails), and run it with a tampered
download (refused before running).

**Acceptance Scenarios**:

1. **Given** a pull request, **When** the Action runs, **Then** it verifies against the pull
   request's base branch as a full ref, with history deep enough for `--base`, and its pass or
   fail is the job's.
2. **Given** a push to the default branch, **When** the Action runs, **Then** it verifies against
   the commit before the push.
3. **Given** a downloaded archive whose checksum or signature does not match, **When** the
   Action runs, **Then** it stops with a clear message and never runs the binary.
4. **Given** a `version` input that is not an exact `vX.Y.Z`, or a release whose signature is not
   from this repository's release workflow, **Then** it refuses rather than trusting the download.
5. **Given** a `token` input, **Then** it is used for the download only and never printed.

---

### User Story 4 - Security problems are noticed between releases (Priority: P2)

Once a week, a scheduled run checks the code with `govulncheck` and scans the latest published
image. A reachable Go vulnerability, or a fixable High or Critical finding in the image, opens
an issue (or updates the open one) instead of only turning a run red. Renovate labels security
updates `security`. `docs/releasing.md` says which of these signals mean "release soon".

**Why this priority**: The operator does not watch Actions runs; an issue is what reaches the operator.
The minter's image carries Debian packages that change after release.

**Independent Test**: Run each scheduled job by hand against a known-vulnerable fixture (an old
dependency version on a scratch branch, an old image) and confirm one issue is opened, and that a
second run updates it rather than opening another.

**Acceptance Scenarios**:

1. **Given** a reachable vulnerability, **When** the weekly run finds it, **Then** an issue labelled
   `security` names the advisory and the affected symbol; a later clean run leaves a comment
   saying it is clear.
2. **Given** the published image has a fixable High or Critical finding, **When** the weekly scan
   runs, **Then** an issue names the package, the fixed version and the image tag.
3. **Given** no findings, **Then** no issue is opened.
4. **Given** a Renovate security update, **Then** its pull request carries the `security` label and
   does not merge automatically.

---

### User Story 5 - A newcomer installs each piece by following one guide (Priority: P1)

A reader lands on the README, sees what Mintmark is and why, and a *Get started* table with one
row per place it runs (their workstation, CI, the minter, deploy hosts, an agent), each linking
to an install guide. Each guide gives copy-paste steps that end in a checked install, and
explains how to check the download. *Try it in ten minutes* runs the local test kit. The
deeper material lives in `docs/how-it-works.md`, the operator guide and the reference.

**Why this priority**: The README today is 414 lines that mix install, setup and runbooks. A
release nobody can install is not a release.

**Independent Test**: On a clean machine, follow each install guide word for word against the
`v0.1.0` release and record any step that fails or needs knowledge the guide does not give.

**Acceptance Scenarios**:

1. **Given** a Linux workstation, **When** the reader follows `docs/install/workstation.md`,
   **Then** they download the archive, check it against the checksums file (and optionally the
   signature), install it on `PATH` with or without root, and `mintmark version` prints the
   release.
2. **Given** each of `ci.md`, `minter.md`, `deploy-host.md` and `agent.md`, **When** followed,
   **Then** the piece is installed and checked, with every hands-on step stating its expected
   result.
3. **Given** the README, **Then** it is about 120 lines, has the *Get started* table, *Try it in
   ten minutes*, a documentation map and a *Versions* note in place of
   the milestone *Status* section, and keeps the existing *Why it exists*, *How it meets them*,
   *Please read before relying on it*, *What it is, and is not*, Security and License sections.
4. **Given** any install guide, **Then** no step pipes a download into a shell.

---

### User Story 6 - The design is described as built, in one place (Priority: P2)

A reader who wants to understand or review Mintmark reads `docs/how-it-works.md`: the problem,
the constraints, who holds which key and what each check trusts, the life of a secret (mint,
verify, render), rotation and the host ledger, the threat model as built, what is out of scope
and the alternatives considered. The 2,800-line product spec moves to
`docs/history/product-spec-v1.md` under a banner saying it is the design as specified before it
was built, no longer maintained. The reference and the operator guide lose their requirement
numbers, which mean nothing without the old spec. The operator guide keeps runbooks only.

**Why this priority**: Decision 1 makes this document the source of truth from now on.

**Independent Test**: Every statement in `how-it-works.md` traces to code, a test or the
reference; no file outside `docs/history/` cites a requirement number or links to the old path.

**Acceptance Scenarios**:

1. **Given** the moved product spec, **Then** it is unchanged apart from the banner and a final
   revision-history entry, and every link to it elsewhere points to the new path or is replaced.
2. **Given** `docs/reference/` and `docs/operator-guide.md`, **Then** no requirement number (`F14`,
   `N3`, ...) remains, and nothing that was explained only by the number is lost.
3. **Given** `docs/history/README.md`, **Then** it explains how Mintmark was built: milestones,
   feature specs, AI assistance and the review process.
4. **Given** the constitution and AGENTS.md, **Then** both name how-it-works and the reference as
   the source of truth.

---

### User Story 7 - An agent adds an app's secrets without help (Priority: P2)

An agent working in an integrated repository loads `skills/mintmark/SKILL.md` and, from an app's
documentation alone, chooses names, types, sizes and `rotation` for each secret, mints them,
maps them in compose, verifies and commits, as F56 describes. An integrator copies the
integration examples (CI workflow, CODEOWNERS, `.gitattributes`, `.gitignore`, a Komodo stack, a
plain deploy script, a pre-commit hook) and has a repository integrated as section 8 of the
product spec requires.

**Why this priority**: The skill is a *must* (F56) that was never built, and it is what makes the
operator's goal ("tell an agent to add this app") work.

**Independent Test**: Give an agent only the skill, a token for the local test kit's minter and
an example app's documentation, and confirm it completes the mint-to-commit loop and that
`verify` passes (F57). Copy the examples into a scratch repository and confirm CI and a deploy
run.

**Acceptance Scenarios**:

1. **Given** an app needing a data-encryption key and a session secret, **When** an agent follows
   the skill, **Then** the first is minted `rotation: forbidden`, the second `allowed`, both named
   with the service's prefix and mapped in compose.
2. **Given** the integration examples copied as documented, **Then** CI passes on a good change and
   fails on a forbidden rotation, and the deploy script renders and starts the service.
3. **Given** `docs/upgrading-sops.md`, **Then** it lists the steps N10 names, and following it for
   a dry-run version bump works.
4. **Given** the repository, **Then** CONTRIBUTING.md, issue templates (bug, feature request, blank
   issues off, a security link to private reporting) and a pull request template exist.

---

### User Story 8 - Three small gaps from milestone 6 are closed (Priority: P3)

A pre-commit hook runs `mintmark verify --staged` and judges exactly what is about to be
committed (#11). A hand acceptance on a host that never got used does not linger as a standing
exception (#40). `mintmark mint` does not write a secret whose identity already exists in the
checkout (#41).

**Why this priority**: Each is small and found in review; none blocks the release, but each is
cheaper now than after users rely on the current behaviour.

**Independent Test**: For each, a test that fails without the change and passes with it.

**Acceptance Scenarios**:

1. **Given** a secret file edited after `git add`, **When** `verify --staged` runs, **Then** it
   judges the staged content, not the working tree.
2. **Given** a pending hand acceptance whose content never arrives, **Then** the next render covering that secret drops it, and the
   content would need a fresh decision (FR-028).
3. **Given** a checkout where `(minted_for, name)` already exists for the requested host,
   **When** `mintmark mint` runs, **Then** it refuses before anything is sent to the minter, naming
   the existing file and the fix (FR-029).

---

### User Story 9 - The repository is tidy and the release is proven (Priority: P2)

AGENTS.md is short (build and test, invariants, rules for changes), with no milestone or review
process. Feature specs, including this one, live under `docs/history/specs/`, and CI's path
filters and tests follow them. A full-history secret scan has been run and every match reviewed.
Every document has been checked once more against the built binary. Then, with the operator's
go-ahead, `v0.1.0` is tagged and each install guide is followed against the real release.

**Why this priority**: It is how the milestone is proven done.

**Independent Test**: The scan report, the doc pass notes and the install walk-through are
recorded; `v0.1.0` exists and installs.

**Acceptance Scenarios**:

1. **Given** the secret scan over every commit, **Then** each match is listed with a verdict (a
   throwaway test key by design, or a real problem fixed), and none is a real secret.
2. **Given** the moved `specs/`, **Then** CI's path filters and the repository tests pass, and no
   link points to the old place.
3. **Given** the operator's go-ahead, **When** `v0.1.0` is tagged, **Then** User Story 1's
   scenarios hold on the real release and every install guide works as written.

---

### Edge Cases

- The release workflow fails part-way (for example, after binaries are uploaded but before the
  image is signed). The release must not be left looking complete; the recovery is written in
  `docs/releasing.md`.
- A tag pushed by mistake, or not on `main`: nothing is published (User Story 1, scenario 4).
- The Action is asked for a version that does not exist: refused, naming the version.
- A private repository whose workflow cannot read the Mintmark release: the Action's error names
  the `token` input and the access setting.
- `go install` from the private repository needs the Go module proxy bypassed and a token; the
  workstation guide says so for the trial and drops it at 1.0.
- `verify --staged` with nothing staged, in a repository with no commits, or during a merge.
- A scheduled scan that cannot reach the registry or the vulnerability database: the run fails
  visibly; it does not open or close an issue on missing data.
- Moving `specs/` while tests read files under `docs/` and `specs/`: the tests and archtest's
  path-filter check must be updated in the same change.

## Requirements *(mandatory)*

### Functional Requirements

**Phase 1: release machinery**

- **FR-001**: The binary MUST report its version, commit and build date through `mintmark
  version` and `mintmark --version`, with `--json` for the first; a build without release
  information MUST say so rather than invent a version (N26).
- **FR-002**: Pushing a semantic-version tag on `main` MUST produce, with no further manual step,
  a published release containing: archives for Linux and macOS on amd64 and arm64 (no Windows: clarified 2026-12-16); a
  SHA-256 checksums file; a keyless signature and certificate for that file; an SBOM; `.deb` and
  `.rpm` packages; and release notes taken from the changelog's section for that version
  (N10, N26, section 13).
- **FR-003**: Releases whose version is below 1.0.0 MUST be marked pre-release.
- **FR-004**: Release binaries MUST be reproducible: the same commit and documented settings give
  identical bytes; the build date comes from the commit, not the clock.
- **FR-005**: The release MUST publish the minter's image only as
  `ghcr.io/<owner>/mintmark:<version>` (no floating tag, N21), for amd64 and arm64, signed
  keylessly and with an SBOM, identified in the docs by digest (N11).
- **FR-006**: The minter's image MUST NOT be offered as a CI tool and gains no Git or other
  tool for that purpose. CI verification MUST be fully supported by the Action (FR-007) on GitHub
  Actions and, on any other CI system, by a documented recipe in `docs/install/ci.md` that
  downloads the release binary, checks its checksum and signature, and runs `mintmark verify
  --base` with a full base ref and enough history.
- **FR-007**: The repository MUST provide a composite GitHub Action (`action.yml`) that downloads
  an exact release version, checks the keyless signature on its checksums file against this
  repository's release workflow identity and the archive's hash against that file, refuses
  anything that fails either check, fetches or demands the history `--base` needs, runs
  `mintmark verify --base` with a full ref for pull requests and pushes, and accepts an optional
  `token` used only for the download. It carries no built-in checksum list (operator, 2026-12-16).
- **FR-008**: A weekly scheduled job MUST run `govulncheck` and open or update one issue labelled
  `security` when a reachable vulnerability is found; a later clean run MUST say so on the issue.
- **FR-009**: A weekly scheduled job MUST scan the most recently published image and open or
  update one issue when a High or Critical finding has a fix available.
- **FR-010**: Renovate MUST label vulnerability-fix pull requests `security` and never merge them
  automatically; the release workflow's actions and tools MUST be pinned and kept current like
  every other.
- **FR-011**: `docs/releasing.md` MUST describe cutting a release (changelog, tag, push, check,
  what to do if the run fails part-way) and *when to release*: a `security` Renovate pull request
  whose advisory `govulncheck` reports reachable, or an image-scan issue for the minter, means
  release soon; otherwise release when the operator chooses.
- **FR-012**: Release jobs MUST run only on version tags, so ordinary pushes cost no extra CI
  time; the required checks (image, test, build, vulncheck) keep their names and still run.
- **FR-013**: Issue #9 is closed with a note that the weekly run has run since milestone 2.

**Phase 2: documentation**

- **FR-014**: Before freezing, the product spec MUST gain a revision-history entry recording
  milestone 7's changes to behaviour and process (FR-001, FR-006's revision of N26, FR-007, FR-026
  to FR-029, the 0.x versioning and the change of source of truth).
- **FR-015**: The product spec MUST move to `docs/history/product-spec-v1.md` with a banner, and
  `docs/history/README.md` MUST explain how Mintmark was built.
- **FR-016**: `docs/how-it-works.md` MUST describe Mintmark as built, in present tense, covering the
  topics in User Story 6, and with `docs/reference/` MUST be named the source of truth in
  AGENTS.md, the constitution and the history banner.
- **FR-017**: The README MUST be restructured as User Story 5, scenario 3 describes. Its
  *Versions* note MUST say, for 0.x, that any release may change commands or formats and only the
  latest release gets fixes; the 1.0 wording is on the *At 1.0* checklist.
- **FR-018**: `docs/install/` MUST hold `workstation.md`, `ci.md`, `minter.md`, `deploy-host.md`
  and `agent.md`, each ending in a check that the install works, each explaining how to check
  the download, and each covering access while the repository is private (decision 3).
  `agent.md` MUST cover preloading `mintmark` into a cloud agent environment such as Claude Code
  on the web: a setup script that downloads the pinned release and checks its checksum (and
  signature) before installing it, the read-only token while the repository is private, the
  agent's `MINTMARK_TOKEN` as an environment secret, and allowing the minter's hostname in the
  environment's network policy. It MUST explain the command versus the API: agents mint with
  `mintmark mint`; a direct API call is still safe, because the minter enforces the token, the
  signed policy and value generation, but it skips the client's local checks, which CI then
  catches at review time.
- **FR-019**: The operator guide MUST hold runbooks only; setup material moves to the install
  guides.
- **FR-020**: Requirement numbers MUST be removed from every document outside `docs/history/`,
  keeping any meaning that depended on them.
- **FR-021**: No document may offer a script that installs whatever a server sends.
- **FR-040**: The documentation MUST have one day-1 path, linked first from the README, that takes
  a new operator from nothing to a first secret minted, verified and deployed (on the local test
  kit, then on a real host) covering only the everyday flow: install, mint, verify, render. It
  MUST NOT require reading any contingency runbook, and it links out to depth only as
  "if you need it" pointers.
- **FR-041**: The operator guide MUST open with an *If this happens* index keyed by what the user
  sees (a symptom, a CI failure, a refusal, an error message), each entry linking to the one
  runbook or reference section that answers it; every runbook is reachable from it.
- **FR-042**: Every refusal or error that has a runbook MUST name it in its message (the guide's
  path and the runbook's heading), as operator commands' `--help` already does; a test MUST fail
  when a message names a heading the guide does not have.
- **FR-043**: Every install guide and the day-1 path MUST end with "where to go next" links (the
  everyday commands' reference, the *If this happens* index), so depth is one link away and never
  inline.

**Phase 3: promised pieces**

- **FR-022**: `skills/mintmark/SKILL.md` MUST cover everything F56 lists, in the Agent Skills
  format, and be tested as F57 describes against the local test kit. It MUST tell agents to mint
  with `mintmark mint` and never by calling the minter's API directly, since the client's local
  checks (FR-029, response checking, the secrets index) only run there.
- **FR-023**: `examples/integration/` MUST provide a CI workflow (using the Action), CODEOWNERS,
  `.gitattributes`, `.gitignore`, a Komodo stack, a plain deploy script and a pre-commit hook,
  each with a line saying where it goes and what to change.
- **FR-024**: `docs/upgrading-sops.md` MUST give the SOPS upgrade steps N10 names.
- **FR-025**: The repository MUST have a short CONTRIBUTING.md (issues welcome, pull requests case
  by case, talk in an issue first, a civility line, a pointer to AGENTS.md), issue templates for a
  bug report and a feature request with blank issues off and a link sending security reports to
  private reporting, and a pull request template (what changed, tests, changelog line).

**Phase 4: small features**

- **FR-026**: `mintmark verify --staged` MUST judge exactly the content in Git's index, with every
  check working as in working-tree mode, and refuse combinations that do not make sense with it
  (#11).
- **FR-027**: The integration examples' pre-commit hook MUST use `--staged`.
- **FR-028**: A pending hand acceptance in the host ledger MUST be dropped by the next render whose
  scope covers that secret and which does not find the accepted content; that render records
  that it dropped it, and `ledger show` no longer lists it. There is no time-based expiry (#40).
- **FR-029**: `mintmark mint` MUST check the checkout, before sending anything to the minter, for
  a secret whose `(minted_for, name)` matches one it is about to mint other than by `--replace`,
  and refuse with a non-zero exit that names the existing file and the fix (a new name mapped in
  compose, as the operator guide describes) (#41). This is an early, convenience check: a
  requester that calls the minter's API directly skips it, and CI (`mintmark verify`) remains the
  point that enforces it.

**Phase 5: tidy and release**

- **FR-030**: AGENTS.md MUST be rewritten short: build and test, the invariants, rules for changes;
  no milestone or review-process instructions. CLAUDE.md still only imports it.
- **FR-031**: The constitution MUST be amended (principle VI) for the new source of truth, with its
  version raised and the reason stated.
- **FR-032**: `specs/` MUST move to `docs/history/specs/`, with CI's path filters, the repository
  tests and every link updated in the same change.
- **FR-033**: A secret scan over the full Git history MUST be run and each match reviewed and
  recorded; any real secret found stops the release until resolved.
- **FR-034**: Every document MUST be checked once more against the built binary (commands, flags,
  outputs, paths).
- **FR-035**: With the operator's go-ahead, and after the milestone's pull request has merged (a
  release tag must be on `main`), `v0.1.0` MUST be tagged and each install guide followed against
  the real release; any fix lands in a follow-up pull request, and in `v0.1.1` if it changes
  something users run.
- **FR-036**: An *At 1.0* checklist MUST record the steps deferred to going public (the milestone 7
  proposal, section 9), as an issue naming that milestone.

**Throughout**

- **FR-037**: Nothing in this milestone may weaken an invariant in AGENTS.md or a principle of the
  constitution; the minter's image gains nothing it does not need (FR-006).
- **FR-038**: No file in the repository may contain the operator's real name; documents say "the
  operator" or "the maintainer".
- **FR-039**: CHANGELOG.md gains a line under *Unreleased* for each change to the software, and its
  *Unreleased* section becomes `0.1.0` at the tag.

### Key Entities

- **Release**: a semantic-version tag on `main` and everything published for it: archives,
  checksums file, signature and certificate, SBOM, packages, notes, the image tag.
- **Version information**: version, commit and build date compiled into the binary, or read from
  Go's build information when installed with `go install`.
- **The Action**: a pinned reference integrators use in CI; trusts a release only by its signature
  from this repository's release workflow.
- **Security issue**: one open issue per kind of finding (code, image), opened or updated by the
  weekly jobs.
- **Pending hand acceptance**: an `accepted_by_hand` ledger item not yet used by a render.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Pushing one tag produces a complete release with no other manual step; the
  operator's part of a release is under 10 minutes.
- **SC-002**: A newcomer installs the command-line tool on a Linux workstation and confirms its
  version in under 5 minutes by following one guide, with no step that needs knowledge the guide
  does not give.
- **SC-003**: Each of the five install guides, followed word for word against `v0.1.0`, ends in a
  working, checked install.
- **SC-004**: An integrating repository's CI check is one step of under 10 lines.
- **SC-005**: The README is at most about 130 lines, and a reader can tell from it, in one
  screen, where to go for each of the five places Mintmark runs.
- **SC-006**: Zero requirement numbers and zero links to the old product spec path remain outside
  `docs/history/`.
- **SC-007**: Every published artefact and the image can be checked by its signature with one
  documented command each.
- **SC-008**: A reachable vulnerability or a fixable High/Critical image finding is visible as an
  issue within 7 days of publication, with no person watching CI.
- **SC-009**: An agent given only the skill, a token and an app's documentation completes the
  mint-to-commit loop on the local test kit with `verify` passing.
- **SC-010**: The full-history secret scan has a recorded verdict for every match.
- **SC-011**: The build, vet and full test suite pass, and the required checks pass on the
  milestone's pull request.
- **SC-012**: A newcomer following only the day-1 path, with no other reading, mints, verifies
  and deploys a first secret on the local test kit in under 30 minutes.
- **SC-013**: Every error message and CI refusal a user can hit, and every runbook, is reachable
  from the *If this happens* index in one step.


## Assumptions

- The operator pushes the `v0.1.0` tag, or tells the build thread to, once the rest is done;
  nothing is tagged without the go-ahead.
- GoReleaser (with Syft for SBOMs and cosign for keyless signing) is the release tool, as
  decided; the image is built from the existing hardened Dockerfile's design, not a new one.
- Keyless signing records the repository and workflow names in the public transparency log
  while the repository is private; this was accepted (decision 4).
- A private repository can share its Action and its release with the operator's other
  repositories through the access settings and the read-only token (decision 3); the guides
  describe both and say they go away at 1.0.
- The weekly `govulncheck` run extends the existing weekly CI run rather than adding a new
  schedule; the image scan is a small separate weekly job. The image-scan tool is chosen in the
  plan after checking which mainstream scanners are currently maintained and safe to pin.
- The integration examples and install guides use the generic names from AGENTS.md
  (`app-host-01`, `myapp`, `mint.example.com`), never the operator's infrastructure.
- Badges (CI, latest release, licence) do not render for anonymous readers of a private
  repository, so they are added at 1.0 and are on the *At 1.0* checklist (plan research R15).
- Moving the documentation may break tests that read documents by path; those tests move with
  them in the same change.
- Phase reviews follow the project's usual process: the build stops after each phase, and fixes
  land before the next phase starts.

## Out of scope

Integrating Mintmark on the operator's infrastructure (the infrastructure repository's own
block); going public; `v1.0.0`; the Git host's provenance attestations; a code of conduct; a
documentation site; an install script; Homebrew, Scoop or an apt repository; removing `.specify/`
or `.claude/skills/` (revisited at 1.0).
