# Plan: Readable values, shared checkouts and release provenance

**Spec**: [spec.md](spec.md) | **Date**: 2026-12-25

No new dependency, flag, command or file format. A minor version: additions, and no change that breaks
a command, the API or a format.

## Findings (sops 3.13.3, run on throwaway files)

- In YAML, JSON and INI, SOPS leaves readable: everything under a key ending `_unencrypted`, comments
  there included; empty strings; null; empty lists and maps. Everything else becomes `ENC[...]`, with type
  `str`, `int`, `float`, `bool`, `time`, `bytes` or `comment`. A comment inside a YAML list is stored as a
  list item of type `comment`.
- `sops decrypt` refuses a readable value anywhere else ("does not match sops' data format"), so refusing to
  seal one stops nothing that works. It only warns about a plaintext comment, so that is listed, not refused.
- `actions/attest` 4.2.2 takes GoReleaser's `checksums.txt` as it is (`subject-checksums`) and needs
  `id-token: write` and `attestations: write`. `actions/attest-build-provenance` is now a wrapper for it.
  The image's attestation is kept by GitHub and not pushed to the registry, where it would sit beside the
  cosign signatures and need further permissions.

## Constitution check

| Principle | Result |
|---|---|
| I. Blind by construction | Pass: nothing is decrypted; messages hold key paths, never values |
| II. Trust only from the operator | Pass: no trust source changes |
| III. Reject, never repair | Pass: one refusal added; key names are quoted when not printable |
| IV. Promises are tested | Pass: each requirement has a test seen to fail without it |
| V. Focused on one job | Pass |
| VI. As-built documentation | Pass: updated in the same change |

## Where

| Part | Files |
|---|---|
| Readable values | `internal/sopsfile/readable.go`, `internal/operator/{seal,edit}.go` |
| Shared checkouts | `internal/signers/{signers,owner_unix,owner_other}.go`, `internal/index`, `internal/operator` |
| Provenance | `.github/workflows/release.yml`, `internal/archtest/release_test.go` |
| CI | `.github/workflows/ci.yml`, `scripts/doc-tests.sh`, `internal/archtest` |
| Documents | how-it-works, reference, operator guide, releasing, install guides, `CHANGELOG.md` |

## Order

1. Readable values. 2. Shared checkouts. 3. Provenance. 4. CI. 5. Documents, with each step.
6. The whole suite with `-race`, `govulncheck`, the test kit's loop, and a real two-user checkout.
7. The release's notes and versions. Tagging follows [releasing.md](../../docs/releasing.md) after merge.
