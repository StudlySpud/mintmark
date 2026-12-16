# Research: Release ready (milestone 7)

Facts checked on 2026-12-16. Where a tool's exact configuration keys matter, the build checks
them against the pinned version's own documentation in its repository (goreleaser.com is not
reachable from the build environment; the same docs live in the GoReleaser repository on GitHub).

## R1. Release tool: GoReleaser v2, pinned

- **Decision**: GoReleaser (open-source edition, v2.x, pinned by version and checksum, installed
  the way `scripts/install-tools.sh` installs `sops`), run by a tag-triggered workflow.
- **Rationale**: Decided by the operator; mainstream for Go, maintained, and covers every artefact
  the spec asks for in one config: cross-builds, archives, `checksums.txt`, signing, SBOMs through
  Syft, `.deb`/`.rpm` through nFPM, release notes from a file, and multi-arch images. GoReleaser
  itself moved to immutable releases in May 2026 and documents cosign v3's bundle format.
- **Alternatives**: a hand-written workflow (more to maintain, the thing the operator prefers to
  avoid); `ko` (images only, no packages or archives).

## R2. Signing: cosign v3 keyless, one bundle per signed file

- **Decision**: Sign `checksums.txt` (not each archive) with `cosign sign-blob --bundle`, which in
  cosign v3 writes one `checksums.txt.sigstore.json` holding the signature and certificate. Sign the
  image by digest with `cosign sign`. Verification pins both the issuer
  (`https://token.actions.githubusercontent.com`) and the identity: the release workflow's path in
  this repository at a `refs/tags/v*` ref (an anchored `--certificate-identity-regexp`).
- **Rationale**: Signing the checksums file covers every artefact with one signature; checking an
  archive is then "signature on checksums.txt, then the archive's hash in it". The identity is
  pinned to this repository's release workflow, so a signature from any other workflow or repo
  fails. Decision 4 accepted that the repository and workflow names appear in the public log.
- **Alternatives**: GitHub artifact attestations (need Enterprise on private repositories; added at
  1.0); a long-lived signing key (a secret to guard and rotate, against the operator's goals).

## R3. SBOMs

- **Decision**: Syft, through GoReleaser's `sboms`, one SPDX JSON SBOM per archive, listed in
  `checksums.txt` and so covered by its signature. For the image, a Syft SBOM attached as a signed
  cosign attestation (`cosign attest --type spdxjson`), checkable with `cosign verify-attestation`.
- **Rationale**: N10 asks for an SBOM per release; a signed attestation is checkable with one
  command (SC-007).

## R4. Reproducible binaries

- **Decision**: `CGO_ENABLED=0`, `-trimpath`, no build ID, `mod_timestamp` and the build date both
  set to the commit's timestamp, the Go toolchain fixed by `go.mod`'s `toolchain` line, version and
  commit injected with `-ldflags -X`. A test rebuilds one target twice and compares hashes; the
  release notes say how to rebuild.
- **Rationale**: Go builds are reproducible with these settings; the commit time makes the date
  deterministic (FR-004).

## R5. Version information

- **Decision**: `internal/version` holds three variables set by `-ldflags -X` in release builds.
  When unset, it reads `runtime/debug.ReadBuildInfo()`: `Main.Version` (set by `go install ...@v`)
  and the `vcs.revision`, `vcs.time` and `vcs.modified` settings Go records in a Git checkout. A
  plain build prints `devel` (and the commit, `+dirty` if modified). No new dependency.
- **Alternatives**: a generated file (needs a generate step and drifts).

## R6. The image: one Dockerfile, a release target

- **Decision**: Keep the hardened Dockerfile as the one description of the image. Split it so the
  hardened Debian stage is shared, with two final targets: the current one (builds from source, used
  by CI's `image` job and the test kit) and a `release` target that copies the release binary for
  the target platform from the build context (GoReleaser's multi-platform image layout). Built for
  `linux/amd64` and `linux/arm64` with Buildx; QEMU is needed only for the `apt-get` step on arm64.
  Tags: exactly `ghcr.io/studlyspud/mintmark:vX.Y.Z`. No floating tag.
- **Rationale**: the released image then contains the byte-identical release binary, and the
  hardening is written once. No Git or other tool is added (clarify Q1).
- **Alternatives**: a second Dockerfile (hardening would drift); building in Docker from source
  (a different binary from the released one).

## R7. Draft first, publish last

- **Decision**: GoReleaser creates the release as a **draft** and uploads everything; the workflow
  then signs and attests the image, runs its own post-release checks (downloads the draft's
  `checksums.txt` and bundle, verifies them with the pinned identity, checks one archive, verifies
  the image signature and attestation), and only then publishes the draft as a pre-release. The
  operator is advised to turn on **immutable releases** (repository setting) and a tag ruleset that
  lets only the admin create `v*` tags.
- **Rationale**: GitHub's guidance for immutable releases is exactly draft, attach, publish. A run
  that fails part-way leaves a draft nobody downloads, never a release that looks complete.
- **Partial failure rule** (decided in the spec thread): if nothing was published (draft only, and no
  image tag pushed), fix and re-run the same tag's workflow. If the image tag or the release was
  published, never reuse the version: release the next patch version. With immutable releases on,
  GitHub enforces that for the release and tag.
- **Tag must be on `main`**: the workflow's first job checks the tagged commit is an ancestor of
  `origin/main` and that the tag matches `vMAJOR.MINOR.PATCH`; otherwise it stops before building.

## R8. The GitHub Action: signature-checked download

- **Decision (operator, 2026-12-16: signature check only)**: a composite
  `action.yml` at the repository root. It installs cosign with the official
  `sigstore/cosign-installer` pinned by commit, downloads the named release's `checksums.txt`, its
  bundle and the runner's archive with `gh release download` (using the `token` input, default the
  workflow's own token), verifies the bundle against the pinned identity, checks the archive's hash
  against `checksums.txt`, then runs `mintmark verify --base` with a full ref. Linux and macOS
  runners, amd64 and arm64; others are refused with a message.
- **Change from the spec**: FR-007 asks for checksums *built into the Action*. That needs a second
  commit after every release (the Action at tag `vX` cannot contain `vX`'s checksums), and users
  must pin a commit made after the release. The signature check pinned to this repository's
  release workflow gives the same assurance against a tampered download without that step.
- **Base ref**: pull requests use `refs/remotes/origin/<base_ref>` after fetching it; pushes use
  `github.event.before` (a full commit ID), or refuse with a clear message for a new branch's first
  push. `actions/checkout` must use `fetch-depth: 0`; the Action checks and says so if history is
  shallow.
- **Private trial**: the infra repository passes the read-only token through `token`; the GitHub
  docs confirm a private repository's actions can be shared with other private repositories owned
  by the same user (Settings, Actions, General, *Access*).

## R9. Weekly checks

- **Decision (code)**: extend the existing weekly CI run's `vulncheck` job: on the schedule, run
  `govulncheck -format json` too and, on a called (reachable) finding, open or update one issue
  titled "govulncheck: reachable vulnerability" labelled `security`, listing advisory IDs and
  symbols; on a clean scheduled run, comment and close it. Uses the `gh` command already on the
  runner with `issues: write` for that job only.
- **Decision (image)**: a new weekly workflow scans the newest published release image with
  **Trivy** (operator's choice, 2026-12-16: familiar from work), installed as a pinned binary whose
  SHA-256 is checked (as `sops` is) and whose release signature is checked with cosign, with no
  third-party action. Run as `trivy image --ignore-unfixed --severity HIGH,CRITICAL --exit-code 1
  --format json`. Findings open or update one issue "Image scan: fixable High/Critical in
  vX.Y.Z", labelled `security`; a clean run comments and closes it. If the scan cannot fetch its
  database or the image, the run fails and touches no issue.
- **Why the safeguards**: in March 2026 (CVE-2026-33634) attackers published a malicious Trivy
  release (v0.69.4, then poisoned images v0.69.5/6) and force-pushed 76 of 77 `trivy-action` tags
  to credential-stealing code. Trivy itself remains mainstream and maintained, and the project has
  since recovered. What protects a user is what this plan does anyway: never use the action, pin
  an exact known-good version, check its checksum and signature, and let Renovate propose upgrades
  as reviewed pull requests rather than taking new releases automatically. Grype was the
  alternative considered.
- **Cost**: two short weekly jobs (about 2 to 4 minutes together).

## R10. Renovate

- **Decision**: add `vulnerabilityAlerts` with `labels: ["security"]` and `automerge: false`, and
  `osvVulnerabilityAlerts: true` so security updates are found from the OSV database even without
  the Git host's alerts. Add the GoReleaser, cosign, Trivy and gitleaks versions to the regex
  manager's `install-tools.sh` pattern. The new workflows' actions are pinned by commit, which
  `helpers:pinGitHubActionDigests` already maintains.

## R11. `verify --staged`

- **Decision**: a third way to read the tree beside the working tree and a commit: `gitread` lists
  the index with `git ls-files --stage -z` and reads blobs with `git cat-file --batch`, never
  writing objects (no `git write-tree`). `--staged` combines with `--base` (the pre-commit example
  uses `--base HEAD`, skipped automatically in a repository with no commits). Unmerged entries
  (a merge in progress with conflicts) are refused with a clear message.

## R12. #40 and #41

- **#40**: `render` already loads the pending `accepted_by_hand` items. For each item whose
  identity is in the render's scope, if the content now present for that identity is not the
  item's `to_sha256` (or the secret is absent), the item is removed and the render's summary says
  "dropped an unused hand acceptance for NAME". Saved with the ledger under its lock.
- **#41**: before sending, `mint` loads every receipt in the checkout (the same reader `verify`
  uses) and refuses with exit 2 if any has the `(minted_for, name)` it is about to mint, unless the
  request is a `--replace` of exactly that file. The message names the file and the operator
  guide's runbook heading.

## R13. Error messages that name their runbook (FR-042)

- **Decision**: one helper formats `see docs/operator-guide.md, "<heading>"`. A repository test
  (in `internal/archtest`) finds every such string in product code and fails when the heading is
  not in the guide, extending the existing `--help` check. The *If this happens* index is checked
  the same way: every runbook heading appears in it.

## R14. Secret scan

- **Decision**: gitleaks (mainstream, maintained), pinned binary with checksum, run once locally
  over the full history (`gitleaks git --log-opts=--all`) in phase 5. The report is reduced to
  path, commit, rule and a verdict per match (never the matched text) and kept with this spec.
  Throwaway test keys generated at run time are expected not to appear; any fixture match gets a
  reason.

## R15. Moving `specs/` and the docs

- `internal/archtest/docs_test.go` and `workflows_test.go` read `specs/` paths and CI's filters;
  they move in the same commit as the files. CI's `changes` filters gain `docs/history/**` in the
  skip list ahead of `docs/**` (history is not read by tests), and archtest checks that list.
- Badges: GitHub's workflow badges and release badges do not render for anonymous readers of a
  private repository. They are added at 1.0 (on the *At 1.0* checklist) instead of now, so the
  README shows no broken images during the trial. The spec is updated to match.

## R16. Day-1 path

- **Decision**: `docs/getting-started.md`: install on the workstation, the test kit's first mint,
  verify and render, then the same on one real host, about 150 lines, linking to the install
  guides and the *If this happens* index. The README's *Try it in ten minutes* is its first section.
