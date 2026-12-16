# Secret scan of the full history (T042, FR-033)

Run 2026-12-16 on branch `claude/project-thread-c6qsy3` at `debc255`, with every branch on GitHub
fetched (`main` and this branch), using the pinned gitleaks 8.30.1 (`scripts/install-tools.sh
--release-tools`) and its default rules:

```sh
gitleaks git --log-opts="--all" --redact --no-banner .
gitleaks git --log-opts="--all --merges --first-parent -m" --redact --no-banner .
```

The first run read every non-merge commit (264 of the 283 commits); the second read what each of
the 19 merges brought into its branch (18 had a diff), so conflict resolutions were covered too.
The matched text is not recorded here.

| # | Rule | Path | Commits | Verdict |
|---|---|---|---|---|
| 1 | `private-key` | `cmd/mintmark/operatorkey_test.go`, line 64 | `0ce3320`, `668ae8d`, `c5077ee`, merge `70bdb07` | False positive: a test input shaped like an OpenSSH private key header around a made-up body containing the word `Canary`. It is not a key; the test checks that `operator-key add` refuses anything shaped like one. |
| 2 | `generic-api-key` | `internal/testkit/serve_test.go`, lines 79 and 95 | `4447c3f`, `0ce3320`, merge `6fde3ab` | False positive: a test value, the base64 of an English phrase describing it, used to check that a malformed decrypted line is never printed. |
| 3 | `generic-api-key` | `docs/product-spec.md` (now `docs/history/product-spec-v1.md`), lines 1828, 1857 and 1885 | `c416d27`, `0ce3320`, merge `6fde3ab` | False positive: the example `token_id` in a sample audit-log line. A token id is a public identifier, never the token, and this one is invented. |

**Result: no real secret in the history.** Nothing needs rewriting or rotating.

Repeat before going public, after fetching every branch, with the same two commands; record any
new match the same way.
