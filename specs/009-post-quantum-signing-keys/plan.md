# Plan: Post-quantum signing keys, and what a removed recipient can still open

**Spec**: [spec.md](spec.md) | **Date**: 2027-01-01

No new Go dependency, flag, command or file format. One new `mintmark.yaml` key. A minor version.

## Findings

- `golang.org/x/crypto` v0.62.0, already in `go.mod`, verifies what OpenSSH 10.6p2's `ssh-keygen -Y sign`
  writes with an `mldsa44-ed25519` key. Its ML-DSA needs Go 1.27, which go.mod's toolchain is; `go.mod`
  still allows Go 1.26, where such a key is refused with a message (FR-005).
- Measured: an armored signature is 5,373 bytes and a public key line about 1.8 KB. The largest possible
  receipt is 6,789 bytes (`TestMaxSize_64_HybridSignatureFits`), so 8 KiB stays.
- `ssh-keygen` 10.2 (Ubuntu 26.04, CI's runner) can neither make nor check the type.
- Debian 13 has OpenSSH 10.0. Its backports have 10.6p2, for amd64 and arm64. There, `openssh-client`
  depends on `systemd | systemd-standalone-sysusers | systemd-sysusers`; naming the second keeps
  systemd itself out of the image.

## Choices

| Choice | Why, and what else was considered |
|---|---|
| `openssh-client` from `trixie-backports` in the image | Debian's own package on the same digest-pinned Debian slim base, as the constitution asks. A build of OpenSSH, or a copied binary, would be ours to patch. Debian testing as a base is neither stable nor supported. **Cost:** Debian's security team does not cover backports; the package's maintainer does. |
| A pinned `ssh-keygen-pq` for the tests | The tests must use a real OpenSSH 10.6, and CI's own is older. `install-tools.sh` takes `ssh-keygen` out of Debian's package, by SHA-256, from `snapshot.debian.org`, whose files stay. It is for tests only, and is skipped where the system's `ssh-keygen` is new enough. |
| No fallback to Ed25519 | A minter that quietly made a weaker key would hide it for years. |

## Constitution check

| Principle | Result |
|---|---|
| I. Blind by construction | Pass: signing stays with `ssh-keygen`; `x/crypto` only verifies |
| II. Trust only from the operator | Pass: a type is accepted; which keys are trusted does not change |
| III. Reject, never repair | Pass: an unknown or pointless `signing_key_type` is refused |
| IV. Promises are tested | Pass: with real OpenSSH 10.6 signatures; see [bites.md](bites.md) |
| V. Focused on one job | Pass |
| VI. As-built documentation | Pass: updated in the same change |

## Order for users

An older `mintmark` refuses the new type. So: update CI and every host first, then change a key
(operator guide, *Replacing the minter's signing key*).
