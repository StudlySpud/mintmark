# Integration examples

Files to copy into a repository that uses Mintmark. Each one starts with a comment saying where it
goes and what to change. The names in them are examples: the hosts `app-host-01`, the app
`myapp`, the repository `acme/infra` and the minter `mint.example.com`.

| File | Goes to | What it does |
|---|---|---|
| [secrets.yml](secrets.yml) | `.github/workflows/secrets.yml` | runs Mintmark's Action on every pull request and push to `main` |
| [CODEOWNERS](CODEOWNERS) | `.github/CODEOWNERS` | sends every trust-file and workflow change to the operator |
| [gitattributes](gitattributes) | `.gitattributes` | keeps Git from changing a byte of a secret file, receipt or seal |
| [gitignore](gitignore) | `.gitignore` | keeps rendered `.env` files and `render`'s temporary files out of Git |
| [komodo-stack.toml](komodo-stack.toml) | your Komodo resource sync | one app's stack, with `render` as its pre-deploy step |
| [deploy.sh](deploy.sh) | the deploy host | a plain deploy: pull, render, compose up, stopping at the first failure |
| [pre-commit](pre-commit) | `.git/hooks/pre-commit` | checks what is about to be committed, before it is |

The guides they come from: [CI](../../docs/install/ci.md), [deploy hosts](../../docs/install/deploy-host.md)
and [First setup](../../docs/operator-guide.md#first-setup).
