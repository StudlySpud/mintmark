# Contract: a release

## Trigger and gates

- Push of a tag matching `^v[0-9]+\.[0-9]+\.[0-9]+$` whose commit is an ancestor of `origin/main`.
  Anything else: the first job fails and nothing is built or published.
- Jobs: `gate` (read-only: the tag is `vX.Y.Z` on `main`, CHANGELOG.md has its section, and the
  version's image tag does not exist yet) → `release`, one job so nothing is handed between jobs:
  GoReleaser builds every archive, package, SBOM and `checksums.txt`, signs `checksums.txt` with a
  cosign bundle, pushes the image by digest with its one version tag and signs it, and uploads a
  **draft** release; the image's SBOM is attached as a signed attestation; the draft is then checked
  as a user would (download by asset id, `cosign verify-blob` with the pinned identity,
  `sha256sum --check`, all four archives present, the linux amd64 binary's `version --json` matches
  the tag and commit, `cosign verify` and `cosign verify-attestation` on the image, no floating
  tag), the published image passes the same hardening checks as CI's (`scripts/check-image.sh`),
  and only then is the draft published (`prerelease: true` below 1.0.0).
- Permissions: the workflow and `gate` read only; `release` alone has `contents: write`,
  `packages: write` and `id-token: write` (keyless signing).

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

`CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid= -X <pkg>.Version=vX.Y.Z -X <pkg>.Commit=<sha> -X <pkg>.Date=<commit time>" ./cmd/mintmark`
with go.mod's toolchain gives the released binary's bytes; `docs/releasing.md` gives the exact line.
