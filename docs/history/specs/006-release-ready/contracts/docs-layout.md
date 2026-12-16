# Contract: documentation layout and links

```text
README.md                    what, why, Try it in ten minutes, Get started table, docs map, Versions note (~120 lines)
docs/getting-started.md      the day-1 path: install, first mint, verify, render (kit, then one real host)
docs/install/                workstation, ci (Action + other CI recipe), minter, deploy-host, agent
                             (incl. cloud agent environments: setup-script preload, tokens, network allowlist;
                             the command versus the API)
docs/how-it-works.md         as-built design; with reference/, the source of truth
docs/operator-guide.md       opens with "If this happens" (symptom -> runbook), then runbooks only
docs/reference/              exact formats and commands; no requirement numbers
docs/releasing.md            cutting a release, when to release, partial failure, repo settings
docs/upgrading-sops.md       the SOPS upgrade runbook
docs/decisions/              unchanged
docs/history/                product-spec-v1.md (banner), README.md, specs/
skills/mintmark/SKILL.md     the agent skill
examples/local/, examples/integration/
```

Link rules, checked by `internal/archtest`:
1. Every runbook heading in the operator guide appears as a link in its *If this happens* index.
2. Every `docs/operator-guide.md, "<heading>"` in product code or `--help` names an existing heading.
3. No `F<n>`/`N<n>` requirement number outside `docs/history/` and `.specify/`.
4. No link to `docs/product-spec.md` or `specs/` outside `docs/history/`.
5. Every relative Markdown link in `README.md`, `docs/` (outside history), `skills/`, `examples/`
   resolves to an existing file (and heading anchor, where given).
6. Each install guide and `getting-started.md` ends with a "Where to go next" section.
