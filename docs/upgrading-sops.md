# Upgrading SOPS

Mintmark uses SOPS twice: the minter encrypts with SOPS's Go library, built into `mintmark`, and
`render`, the operator commands and the tests run the `sops` command line. The two must be the
same version, and an upgrade is never merged on a passing build alone: SOPS promises nothing about
the library code the minter uses, so a person reads what changed first.

This runbook is for the maintainer. Users get the new version with the next release: its
`install-tools.sh` pins the matching `sops`.

## When

Renovate opens one pull request, grouped as `sops`, that moves the Go module
`github.com/getsops/sops/v3` and the `sops` command line together. Its CI fails at first, on
purpose: the command line's checksums in `scripts/install-tools.sh` are pinned by a person.

## Steps

1. **Read the release notes** of every SOPS version between the current one and the new one
   (<https://github.com/getsops/sops/releases>). Look for anything touching the dotenv format,
   age recipients, the metadata SOPS writes (`sops_*` lines), `updatekeys`, MAC calculation or
   the `.sops.yaml` rules. If any of those changed, plan to check that area by hand in step 5,
   beyond the tests.
2. **Move every pin to the same version,** on the Renovate branch:
   - `go.mod` and `go.sum`: the Go module (Renovate did this; check `go mod tidy` changes nothing);
   - `scripts/install-tools.sh`: `SOPS_VERSION` (Renovate did this);
   - `internal/mint/encrypt.go` and `internal/testkit/tools.go`: `SopsVersion`;
   - documents that name the version: `docs/install/workstation.md`, `AGENTS.md`,
     `docs/reference/secret-file.md` (`git grep -n '<old version>' -- ':!docs/history' ':!specs'`
     finds them).
3. **Pin the command line's checksums:**

   ```sh
   scripts/update-tool-sums.sh sops
   git diff scripts/install-tools.sh
   ```

   It takes the sums from the SOPS release's own checksums file, downloads each binary and checks
   they agree before writing. Review the diff: only the `SOPS_SHA256_*` lines change.
4. **Install it and run the whole suite:**

   ```sh
   scripts/install-tools.sh
   sops --version --disable-version-check        # the new version
   go build ./... && go vet ./... && go test -count=1 ./...
   ```

   `internal/mint`'s compatibility tests prove a minted file decrypts with the new `sops`, with
   each recipient's key, to exactly the bytes minted, and that its metadata carries the same fields
   as a file `sops` itself encrypts; `TestMint_N12_SopsVersion` fails if the module and
   `SopsVersion` disagree. The verify, operator and render tests then run every path through the
   new command line: re-keying with `updatekeys`, seals, approvals and rendering.
5. **Walk the test kit's loop** with the new `sops`:
   `examples/local/setup.sh --fresh --loop /tmp/mintmark-kit`. It must end with
   `Done: minted, verified, rendered and deployed.` (or stop after render without Docker). It
   mints with the new library and renders with the new command line, end to end.
6. **Record it** in `CHANGELOG.md` under *Unreleased*: "SOPS upgraded to X.Y.Z (the minter's
   library and the `sops` command line)", with anything from step 1 that users notice.
7. **Merge, then release.** A SOPS fix that matters for security is a reason to release soon
   ([Releasing](releasing.md)).

## Once released, on each machine

The new release's archive holds an `install-tools.sh` pinning the new `sops`. On each deploy host,
after installing the new `mintmark`: `sudo ./install-tools.sh --sops-only` (with `--prefix
/opt/mintmark/bin` for Komodo), and on workstations `./install-tools.sh --user-tools`. Update
the minter's image to the new version as any other release. Files minted before the upgrade keep
verifying and decrypting: receipts cover the values, not the SOPS version.

## If it goes wrong

- **A compatibility test fails:** do not merge. The new library writes something the command
  line or the verifier reads differently. Find which field from the test's message, check the
  release notes and SOPS's issues, and either wait for a fix or hold the upgrade (close the
  pull request; Renovate offers the next version).
- **It fails only on the checksum step:** the release's checksums file and its binaries disagree.
  Do not pin anything; report it to SOPS.
- **A problem shows after release:** release the next patch version with the previous SOPS
  pinned again (both pins, as in step 2), and say why in its notes.
