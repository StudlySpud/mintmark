# Quickstart: checking milestone 2 works

How to show, end to end on one computer, that this milestone does what its spec says. The
automated tests do all of this and more; this guide is for a person (or an agent) checking by
hand, and for the reviewer of the milestone's pull request.

## Prerequisites

- Go 1.27.5 (or any Go that downloads the pinned toolchain from `go.mod`)
- `sops` 3.13.3, `ssh-keygen` (OpenSSH 8.9 or later), `git`: `scripts/install-tools.sh`
  installs the pinned ones
- For the hand checks below only: `age-keygen` 1.4.0 or later, to make post-quantum keys. The
  automated tests do not need it.

## 1. Build and run the tests

```bash
go build ./...
go vet ./...
go test ./...
govulncheck ./...
```

Expected: all pass. `go test` covers every acceptance scenario in [spec.md](spec.md), named by
requirement (FR-020).

## 2. Make a throwaway repository by hand

```bash
cd "$(mktemp -d)" && git init -q
age-keygen -o host.key 2>/dev/null
ssh-keygen -q -t ed25519 -N '' -f minter                 # throwaway signing key
mkdir -p .mintmark hosts/app-host-01/secrets/myapp
echo "mint-01 namespaces=\"mintmark/v1\" $(cat minter.pub)" > .mintmark/allowed_signers
printf 'creation_rules:\n  - path_regex: ^hosts/app-host-01/\n    age: %s\n' \
  "$(age-keygen -y host.key)" > .sops.yaml
```

Encrypt one file with `sops` (`--input-type dotenv --output-type dotenv
--filename-override <path>`), write a receipt following
[receipt-format.md](contracts/receipt-format.md), and sign its manifest with
`ssh-keygen -Y sign -f minter -n mintmark/v1`. The test helpers do exactly these steps; reading
them is the quickest way to see them.

## 3. Checks to try

| Do this | Expect |
|---|---|
| `mintmark verify` | exit 0, "rotation check skipped" |
| Change one character of the encrypted value | exit 1, `FAILED content-hash` |
| Delete the `.mint` file | exit 1, `FAILED pairing` |
| Sign the receipt with a second, untrusted key | exit 1, `FAILED signature` |
| Change `minted_by` to another name and re-sign with the trusted key | exit 1, `FAILED signature`: the key's entry does not list that name |
| Add a classic key (`age-keygen -pq=false`) to `.sops.yaml` and re-key | exit 1, `FAILED recipients`; exit 0 with `--allow-classic-recipients` |
| `sops updatekeys --input-type dotenv` after changing recipients | content hash unchanged; exit 0 |
| `unix2dos` the receipt | exit 1, `FAILED line-endings` with the `.gitattributes` hint |
| Commit; mint again with `rotation: forbidden` at the base; replace it in a branch; `mintmark verify --base main` | exit 1, `FAILED rotation`, with the summary above it |
| Same, but delete the file instead | exit 0, summary lists `DELETED (rotation: forbidden)` first |
| `git mv` the file to another host's path and re-key for it | exit 0 with `--base`, "moved from … ; minted for app-host-01" |
| Edit `.mintmark/allowed_signers` in the branch | exit 1, `FAILED trust-files` |
| `--json` on any of the above | the same verdict as one JSON object ([verify-cli.md](contracts/verify-cli.md)) |

## 4. The hand check (F16)

Follow "Checking one by hand" in [receipt-format.md](contracts/receipt-format.md). The answer
must agree with `mintmark verify`.

## 5. The project's CI

Open a pull request with a deliberately failing test: CI must fail. Revert it: CI must pass.
Check that every `uses:` in `.github/workflows/` names a full commit hash.
