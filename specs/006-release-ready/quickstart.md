# Quickstart: validating milestone 7

Run from the repository root after `scripts/install-tools.sh` (add `--release-tools` for
GoReleaser, cosign, Grype and gitleaks, from phase 1 on).

## 1. Version (phase 1)

```sh
go build -o /tmp/mm ./cmd/mintmark && /tmp/mm version     # devel, commit, +dirty if modified
go run ./cmd/mintmark --version
```
Expected: no invented version; `--json` gives one object ([contracts/version.md](contracts/version.md)).

## 2. Release config without publishing (phase 1)

```sh
goreleaser check
goreleaser release --snapshot --clean --skip=publish,sign
ls dist/   # 6 archives, .deb/.rpm x2, SBOMs, checksums.txt
dist/mintmark_linux_amd64_v1/mintmark version
```
Rebuild the linux/amd64 binary with the line in `docs/releasing.md` and compare `sha256sum`:
identical. Build the image's `release` target from `dist/` for both platforms; check it runs
`healthcheck` and keeps the hardening checks CI runs on the source image.

## 3. The Action (phase 1)

Run the Action's script locally against the snapshot (a local `file://` mode is only in the test
harness, never in `action.yml`): a good archive passes; a flipped byte, a missing bundle, a
shallow clone and an unknown platform are each refused with the documented message.

## 4. Weekly jobs (phase 1)

`workflow_dispatch` each once on the branch after merge-ready review, against a scratch tag or a
fixture JSON (the issue step reads a file, so it is tested locally with `gh` in dry-run). Expected:
one issue on findings, a comment and close on a clean run, nothing on an error.

## 5. Docs (phase 2)

```sh
go test ./internal/archtest/ -run 'Docs|Links|Runbook' -count=1
```
Then follow `docs/getting-started.md` on a fresh kit (`examples/local/setup.sh`) with a timer:
under 30 minutes, no other document needed (SC-012).

## 6. Skill and examples (phase 3)

A fresh agent with only `skills/mintmark/SKILL.md`, a kit token and an example app's docs mints,
maps, verifies and commits (SC-009). Copy `examples/integration/` into a scratch repository: CI
passes on a good change, fails on a forbidden rotation; the deploy script renders and starts.

## 7. Small features (phase 4)

```sh
go test ./internal/verify/ ./internal/render/ ./internal/ledger/ ./cmd/mintmark/ -run 'Staged|Dropped|IdentityExists' -count=1
```
Each test is shown failing with its change reverted.

## 8. Release (phase 5, after the operator's go-ahead)

Tag `v0.1.0`; the workflow publishes a pre-release only after its `check` job passes. Then follow
each `docs/install/*.md` word for word on a clean machine or container against the real release
(SC-003), including the `cosign verify-blob` and `cosign verify` commands (SC-007).
