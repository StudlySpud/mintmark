# Releasing Mintmark

How a version of Mintmark is released, how anyone can check a release, and when to cut one.
Releases are cut by the maintainer, from `main`, by pushing a version tag. Everything else is
done by the release workflow (`.github/workflows/release.yml`).

## What a release contains

Each release `vX.Y.Z` publishes, all built from the tagged commit:

- `mintmark_X.Y.Z_<os>_<arch>.tar.gz` for Linux and macOS, on amd64 and arm64. (Windows is not
  built: use the Linux binary under WSL.) Each archive holds the binary, `LICENSE`, `README.md`,
  `CHANGELOG.md`, `SECURITY.md`, `install-tools.sh` (which installs the `sops` a deploy host
  needs, checked against the checksum it pins) and the agent skill `skills/mintmark/SKILL.md`, and has an SPDX SBOM beside it (`.sbom.json`).
- `.deb` and `.rpm` packages for Linux.
- `checksums.txt`, the SHA-256 of every file above, and `checksums.txt.sigstore.json`, a cosign
  signature bundle for it. Checking that one signature and then the checksums checks everything.
- The minter's image, `ghcr.io/studlyspud/mintmark:vX.Y.Z`, for amd64 and arm64, signed with
  cosign and carrying a signed SBOM attestation. The SBOM is taken from the amd64 image; the
  arm64 image is built from the same Dockerfile and the same Debian packages. There is no `latest` or other moving tag: a
  deployment names the exact version.
- From 1.1.0, GitHub build provenance for every file in `checksums.txt` and for the image: GitHub's own
  signed record of the workflow, commit and tag that built it. GitHub keeps it, under the repository's
  *Attestations*, not among the release's files or beside the image.

The release notes are the version's section of `CHANGELOG.md`. Versions below 1.0.0 were
marked as pre-releases.

## Before the first release

Run the *Image scan* workflow once by hand (Actions, *Image scan*, *Run workflow*, on `main`).
With no release yet it scans nothing; instead it asks the registry about an unused version
exactly as the release gate will. It must end green. If it fails with "cannot tell", the gate
would stop the first release the same way, before building anything: fix that first, so the
first tag is not spent on it.

## Cutting a release

1. **Choose the version.** A change that breaks a command, the API or a file format raises the
   major version (`v2.0.0`); a new feature the minor (`v1.1.0`); a fix the patch (`v1.0.1`). A version number is
   used once, ever (see *When a release fails*).
2. **Write the notes.** In a pull request to `main`, rename `CHANGELOG.md`'s `## [Unreleased]`
   heading to `## [X.Y.Z] - YYYY-MM-DD` and add a new, empty `## [Unreleased]` above it. Raise
   the version the install guides download (the check below lists any it finds stale), and tag soon after
   merging: until then `main`'s guides name a release that does not exist. Check the notes print:

   ```sh
   scripts/release-notes.sh vX.Y.Z
   ```

   Merge the pull request, and wait until CI has passed on the merge commit on `main`.
3. **Tag the merged commit on `main` and push the tag.** Use the merge commit itself, after
   fetching:

   ```sh
   git fetch origin main
   git tag -a vX.Y.Z -m "Mintmark vX.Y.Z" origin/main
   git push origin vX.Y.Z
   ```

4. **Watch the release workflow** in the repository's Actions tab. It:
   1. refuses a tag that is not `vX.Y.Z`, is not on `main`, is on a commit where CI has not
      passed, has no `CHANGELOG.md` section, or whose image tag already exists, before building
      anything. CI does not run again for the tag: the commit already passed it on `main`. If
      the tag was pushed before main's CI finished, wait for it, then re-run the release;
   2. builds everything, signs it, pushes the image, uploads a **draft** release and attests the build
      provenance of every file and the image;
   3. checks the draft as a user would: downloads every file, checks the signature and every
      checksum, that all four archives and the four packages are there, the binary's
      `mintmark version`, the image's signature and SBOM attestation, the build provenance of every file and the image, and the hardening of both
      the amd64 and arm64 images;
   4. publishes the release only if every check passed.

   A run that ends green has published the release.
5. **Check it from outside**, on your own machine, as in *Checking a release* below.

## When a release fails

What to do depends on one thing: **whether the version's image tag exists.** GoReleaser pushes
the image part-way through the step "Build, sign and upload a draft release", before the draft
appears, so which step failed does not tell you. Ask the registry (logged in to `ghcr.io` with a
token that can read the package):

```sh
docker buildx imagetools inspect ghcr.io/studlyspud/mintmark:vX.Y.Z
```

- **"not found": nothing was published.** If the cause was outside the code (a setting, an
  outage), re-run the failed jobs from the Actions tab. If the code needs a fix, delete the draft
  release if there is one and release the fix as the next patch version: the tag already names
  the broken commit, and the tag ruleset stops it moving.
- **The image is shown, or the release was published:** someone may already have pulled or
  downloaded it. Never reuse the version. Delete the draft release if one is left, fix the cause,
  and release the next patch version (`vX.Y.Z+1`). The workflow checks the image tag both in its
  gate and again just before it builds, so a re-run refuses to push over an existing image.
- **Any other answer** (refused, an error): find out why before doing anything. The workflow
  treats "cannot tell" the same way and stops.
- **A published release turns out to be broken:** say so in its release notes (the notes can be
  edited; the files cannot), and release the next patch version with the fix.

## Checking a release

Anyone can check that a release was built by this repository's release workflow from a tagged
commit, and has not been changed since. You need [cosign](https://github.com/sigstore/cosign)
v3 or later. In a folder holding `checksums.txt`, `checksums.txt.sigstore.json` and the files you
downloaded:

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/StudlySpud/mintmark/.github/workflows/release.yml@refs/tags/vX.Y.Z
sha256sum --check --ignore-missing checksums.txt   # on macOS: shasum -a 256 --check --ignore-missing
```

Both must succeed. The first proves `checksums.txt` was signed by the release workflow running
for exactly that tag; the second proves your files match it. Then check the image:

```sh
cosign verify ghcr.io/studlyspud/mintmark:vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/StudlySpud/mintmark/.github/workflows/release.yml@refs/tags/vX.Y.Z
cosign verify-attestation --type spdxjson ghcr.io/studlyspud/mintmark:vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/StudlySpud/mintmark/.github/workflows/release.yml@refs/tags/vX.Y.Z
```

The signatures are keyless: there is no Mintmark signing key to leak. Each one is recorded in
Sigstore's public transparency log, Rekor, which is what lets anyone check it later.

cosign must be v3 or later: 2.x reports "no signatures found" for the image.

### With the GitHub CLI instead

From 1.1.0, [`gh`](https://cli.github.com), logged in to any GitHub account, checks one file in one step,
with no `checksums.txt` and no cosign:

```sh
gh attestation verify mintmark_X.Y.Z_linux_amd64.tar.gz --repo StudlySpud/mintmark \
  --signer-workflow StudlySpud/mintmark/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
gh attestation verify oci://ghcr.io/studlyspud/mintmark:vX.Y.Z --repo StudlySpud/mintmark \
  --signer-workflow StudlySpud/mintmark/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
```

It proves the same thing: this repository's release workflow built exactly this file, for exactly that
tag. Releases before 1.1.0 have no provenance, so this reports none for them: use cosign.

## Rebuilding a binary to compare

The binaries are reproducible: the same source and the same Go give the same bytes. To rebuild
one, take the commit and build date from the released binary itself:

```sh
mintmark version --json      # the released binary: note "commit" and "date"
git checkout vX.Y.Z          # in a clone of this repository
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o mintmark-rebuilt \
  -ldflags "-s -w -buildid= \
    -X github.com/StudlySpud/mintmark/internal/version.Version=vX.Y.Z \
    -X github.com/StudlySpud/mintmark/internal/version.Commit=<commit> \
    -X github.com/StudlySpud/mintmark/internal/version.Date=<date>" \
  ./cmd/mintmark
sha256sum mintmark-rebuilt   # equals the released binary's sha256sum
```

Set `GOOS` and `GOARCH` to the archive you are comparing. Go fetches the toolchain `go.mod`
names, so any recent Go works.

## When to release

Releases happen when the maintainer chooses. Renovate raises ordinary dependency updates in one
pull request on the 1st of each month, with SOPS, the base images and Go in their own, so a release
after merging those is a good rhythm. Two exceptions mean **release soon**:

- **A security fix that reaches Mintmark's code.** Renovate opens a pull request at once, labelled
  `security`, with the advisory and its severity. Check whether the code can reach it: the weekly
  govulncheck run opens an issue titled *govulncheck: reachable vulnerability* when it can, and
  CI's `vulncheck` job fails. Reachable: merge the fix and release the next patch version. Not
  reachable: merge it with the next ordinary release.
- **A fixable High or Critical vulnerability in the published image's Debian packages.** The
  weekly image scan (Debian packages only; the Go code is govulncheck's job) opens an issue titled *Image scan: fixable High/Critical in vX.Y.Z*. Most of the image's
  packages come with the Debian base image, which the `Dockerfile` pins by digest; only
  `openssh-client` (from Debian's backports), and what it adds, is installed at its current version when the image is built. So
  releasing again is not enough by itself: first update the `debian:` digest in the `Dockerfile`
  to the tag's current one (`docker buildx imagetools inspect debian:<tag>` shows it), then
  release the next patch version, even with no code change. Renovate raises the digest too, but
  only once a month. If Debian has the fix and the base image does not yet, wait for the base
  image to be rebuilt. The issue closes itself after a clean scan. OpenSSH itself comes from
  backports, which Debian's security team does not cover: a fix comes from the package's maintainer, so
  watch OpenSSH's own announcements too.

Both issues carry the `security` label and close themselves once a later run finds nothing.

## Repository settings that protect releases

Two settings stop a published release from being changed or replaced. They are set once by
the maintainer, in the repository's settings on GitHub:

- **Release immutability** (Settings, General, *Releases*: **Enable release immutability**).
  Once published, a release's files and its tag can no longer be changed or deleted, and the
  version number cannot be reused even if the release is deleted. Drafts are not affected, which
  is why the workflow uploads a draft first and publishes it last.
- **A tag ruleset for `v*`** (Settings, Rules, Rulesets, *New tag ruleset*): targets tags
  matching `v*`, with *Repository admin* on the bypass list, and turns on *Restrict creations*,
  *Restrict updates*, *Restrict deletions* and *Block force pushes*, so only the maintainer
  pushes a version tag and, once pushed, it always names the same commit.
