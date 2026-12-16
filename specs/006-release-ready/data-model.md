# Data model: Release ready

## Release

| Field | Rule |
|---|---|
| tag | `vMAJOR.MINOR.PATCH`, on `main`; created only by the operator |
| state | `draft` (assets uploading, checks running) → `published` (pre-release below 1.0.0); a part-failed run stays `draft` |
| archives | `mintmark_<version-without-v>_<os>_<arch>.tar.gz` (`.zip` on Windows) for os in linux, darwin, windows and arch in amd64, arm64 |
| packages | `.deb` and `.rpm` for linux amd64 and arm64 |
| sboms | one SPDX JSON per archive |
| checksums.txt | SHA-256 of every archive, package and SBOM |
| checksums.txt.sigstore.json | cosign v3 bundle (signature + certificate) over `checksums.txt` |
| notes | the CHANGELOG section for that version, verbatim |
| image | `ghcr.io/studlyspud/mintmark:<tag>`, linux/amd64 + linux/arm64 index, signed by digest, SBOM attestation |

Version rules: a version is never reused once anything was published (research R7).

## Version information

| Field | Source |
|---|---|
| version | `-ldflags -X` in releases; else `Main.Version` from build info (`go install @v`); else `devel` |
| commit | `-ldflags -X`; else `vcs.revision` (+`dirty` when `vcs.modified=true`); else `unknown` |
| date | the commit timestamp (`-ldflags -X`); else `vcs.time`; else `unknown` |
| go | `runtime.Version()` |
| platform | `GOOS/GOARCH` |

## The Action

Inputs: `version` (required, exact `vX.Y.Z`), `base` (optional full ref or commit; default per event),
`path` (optional, default `.`), `token` (optional, default the workflow's token), `args` (optional
extra `verify` flags from an allow-list: `--json`). Output: `result` (`pass`/`fail`). See
[contracts/action.md](contracts/action.md).

## Security issue (one per kind)

| Kind | Title | Label | Opened/updated when | Closed when |
|---|---|---|---|---|
| code | `govulncheck: reachable vulnerability` | `security` | scheduled run finds a called vulnerability | next scheduled clean run (comment, then close) |
| image | `Image scan: fixable High/Critical in <tag>` | `security` | weekly scan finds a fixable High or Critical | next clean scan of the same or newer tag |

Found by exact title among open issues; never more than one open per kind.

## Pending hand acceptance (ledger `accepted_by_hand` item)

States: `pending` → `used` (the next render sees exactly `to_sha256`: recorded as accepted by hand,
item removed, as today) or → `dropped` (a render whose scope covers the identity finds other content
or no secret: item removed, render summary line). No new fields; no time-based expiry.

## Secret identity (for #41)

`(minted_for, name)` from each receipt in the checkout. A mint request for host H and name N
collides when a receipt has `minted_for = H` and `name = N` and the request is not a `--replace` of
that receipt's secret file.
