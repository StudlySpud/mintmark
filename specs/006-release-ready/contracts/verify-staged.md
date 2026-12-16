# Contract: `mintmark verify --staged`

```text
mintmark verify --staged [--base <ref>] [other verify flags]
```

- Reads every path from Git's index (`git ls-files --stage -z`) and its content from the object
  store (`git cat-file --batch`); never the working tree, never writes objects.
- Every check runs as in working-tree mode; with `--base`, the change is base → index.
- `--base HEAD` in a repository with no commits: treated as no base, and said so on stderr.
- Unmerged index entries: exit 2, "the index has unresolved merge conflicts".
- `--staged` with explicit file paths, or with `--signed-by`: exit 2 (usage).
- Exit codes and output as `verify` ([docs/reference/verify.md](../../../docs/reference/verify.md)).

Pre-commit hook (in `examples/integration/`): `mintmark verify --staged --base HEAD`.
