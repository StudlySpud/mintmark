# Contract: a release

## Trigger and gates

- Push of a tag matching `^v[0-9]+\.[0-9]+\.[0-9]+$` whose commit is an ancestor of `origin/main`.
  Anything else: the first job fails and nothing is built or published.
- Jobs: `gate` → `goreleaser` (draft release with all assets; image pushed by digest, then tagged) →
  `sign-image` (cosign sign + SBOM attestation by digest) → `check` (downloads the draft's
  `checksums.txt` and bundle, `cosign verify-blob` with the pinned identity, `sha256sum --check` on
  one archive per OS, `cosign verify` and `cosign verify-attestation` on the image, runs the linux
  amd64 binary's `version` and compares) → `publish` (undraft; `prerelease: true` below 1.0.0).
- Permissions: `contents: write` (release), `packages: write` (image), `id-token: write`
  (keyless signing), each on the job that needs it only.

## Published names

See [data-model.md](../data-model.md#release). Image: `ghcr.io/studlyspud/mintmark:vX.Y.Z` only.

## How a user checks

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/StudlySpud/mintmark/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
sha256sum --check --ignore-missing checksums.txt
cosign verify ghcr.io/studlyspud/mintmark:vX.Y.Z  --certificate-oidc-issuer ... --certificate-identity-regexp ...
cosign verify-attestation --type spdxjson ghcr.io/studlyspud/mintmark:vX.Y.Z ...
```

## Failure

A failure before `publish` leaves a draft and, possibly, an image tag. If no image tag was pushed:
delete the draft, fix, re-run. If the image tag exists: never reuse the version; release the next
patch (`docs/releasing.md`).

## Reproducibility

`CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid= -X <pkg>.version=vX.Y.Z -X <pkg>.commit=<sha> -X <pkg>.date=<commit time>" ./cmd/mintmark`
with go.mod's toolchain gives the released binary's bytes; `docs/releasing.md` gives the exact line.
