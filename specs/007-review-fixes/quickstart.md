# Quickstart: checking the review fixes

**Prerequisites**: the tools `scripts/install-tools.sh` installs, and those listed in `AGENTS.md`.
Expected messages are in [contracts/behaviour.md](contracts/behaviour.md).

## Automated

Run `go build ./...`, `go vet ./...` and `go test -count=1 ./...`; all pass. For each fix, undo it
alone, see its test fail, and restore it.

## By hand

Use the [test kit](../../docs/reference/test-kit.md) for a throwaway repository, keys and host.

| # | Do | Expect |
|---|---|---|
| 1 | Seal `mail v2.env.sops` in the host's folder; render three times, the last for another service | All exit 0; the second says `unchanged` |
| 2 | Render with v0.1.1 until it refuses its own ledger, then with this build | Exit 0; `ledger show` lists every earlier entry |
| 3 | Put different sealed `config.yaml` files for one service on two hosts; move both to a third, with `--dry-run` and without | Exit 1 naming both; `git status` shows no change |
| 4 | Render `myapp`, then the same with `--service myap` | Exit 2 naming `myapp`; the `.env` has the same checksum |
| 5 | Render with `--dir` set to an empty folder | Exit 2; same checksum |
| 6 | Delete the service's last secret, with its deletion approval if it is forbidden; render twice | Exit 0 both times; the `.env` is empty |
| 7 | Render `--service mailer --include <sealed file>` for a service with no minted file | Exit 0, with the note |
| 8 | Remove write permission from the output's folder; render; restore it; render again | Exit 2 saying the ledger was saved; then exit 0 |
| 9 | Name a source that an interrupted move already moved | Exit 2 naming `mintmark index` and `mintmark verify` |
| 10 | Roll back `mail v2.env.sops` to an older version and run `mintmark accept` on it | `verify` passes, and the host accepts it |

Restore permissions after step 8. Run it as an ordinary user: root ignores them.
