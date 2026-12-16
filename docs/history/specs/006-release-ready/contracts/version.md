# Contract: `mintmark version`

```text
mintmark version [--json]
mintmark --version
```

Text (both forms):

```text
mintmark v0.1.0
commit  4f3c2a1e9b...          (full 40-hex commit; " (modified)" after it if built from a modified tree)
built   2026-12-20T03:14:15Z   (the commit's timestamp, UTC)
go      go1.27.5 linux/amd64
```

`--json`: `{"version":"v0.1.0","commit":"4f3c...","dirty":false,"date":"2026-12-20T03:14:15Z","go":"go1.27.5","platform":"linux/amd64"}`.

Without release information: `version` is the module version (`go install ...@v0.1.0`), the
version Go derives from the checkout (a tag or pseudo-version), or `devel`; `commit` and `date` are
what Go recorded, or `unknown` (a module install records none). Never a made-up number. Exit 0; reads no file,
environment variable or network; extra arguments are exit 2. `--version` accepts no other flag.
