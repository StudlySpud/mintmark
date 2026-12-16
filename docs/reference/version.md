# `mintmark version`

```text
mintmark version [--json]
mintmark --version
```

Prints what the binary was built from. Reads no file, environment variable or network, and needs
no Git checkout. Exit 0; any argument (or, with `--version`, any flag) is exit 2.

```text
mintmark v0.1.0
commit  4f3c2a1e9b0d8c7f6a5e4d3c2b1a09f8e7d6c5b4
built   2026-12-20T03:14:15Z
go      go1.27.5 linux/amd64
```

`--json` prints the same as one object:
`{"version":"v0.1.0","commit":"4f3c...","dirty":false,"date":"2026-12-20T03:14:15Z","go":"go1.27.5","platform":"linux/amd64"}`.

| Built by | `version` | `commit` | `built` |
|---|---|---|---|
| A release | the tag | the tagged commit | the commit's time (so rebuilds are identical) |
| `go install github.com/StudlySpud/mintmark/cmd/mintmark@v0.1.0` | `v0.1.0` | `unknown` (Go records none for a module install) | `unknown` |
| `go build` in a checkout | the version Go derives from Git (a tag, or a pseudo-version such as `v0.0.0-20261216090000-abcdef123456+dirty`), or `devel` | the checked-out commit | its commit time |

A commit followed by `(modified)` (`"dirty": true`) was built from a checkout with uncommitted
changes. Nothing here is invented: an unknown fact reads `unknown`.
