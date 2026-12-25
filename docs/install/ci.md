# Checking secrets in CI

CI is where every change to your repository's secret files is checked before it can merge.
`mintmark verify --base` checks each encrypted file against its signed receipt or the operator's
seal, using only the trust files on the branch being merged into, never ones from the change
itself. It decrypts nothing and needs no key.

On GitHub, use Mintmark's Action. On any other CI, the recipe below does the same in a few lines.

Add this check **after** the minter's key is in `.mintmark/allowed_signers` on your main branch
([First setup](../operator-guide.md#first-setup), step 7): until then `verify --base` has no key to
check receipts with and fails every change.

## On GitHub: the Action

Add a workflow, for example `.github/workflows/secrets.yml`:

```yaml
name: secrets
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<commit> # pin by commit
        with:
          fetch-depth: 0               # verify --base reads the base branch's history
      - uses: StudlySpud/mintmark@<commit> # vX.Y.Z
        with:
          version: vX.Y.Z
```

Pin both actions by their full commit id, with the version in a comment, and name the same
Mintmark release in `version` (Renovate or Dependabot keep both up to date). The Action downloads
exactly that release, refuses to run it unless its signature comes from Mintmark's release
workflow at that tag and its checksum matches, and then runs `mintmark verify --base` against
the pull request's base branch (on a push, the previous commit). It runs on Linux and macOS
runners.

Its other inputs are optional: `base`, a full ref (`refs/remotes/origin/main`) or commit to
compare with instead; `path`, the repository root when it is not the workspace; and `token`, the
token that downloads the release (default: the workflow's own), for a private fork of Mintmark. Its output `result` is `pass` or `fail`, for a later step.

## Make it a required check

A check that can be skipped protects nothing. In your repository's branch rules (*Settings*,
*Rules*, or *Branches*), require the `verify` job to pass before merging, and add a `CODEOWNERS`
rule naming the operator for the trust files and the workflows:

```text
/.sops.yaml          @your-operator
/.sops.yaml.sig      @your-operator
/.mintmark/          @your-operator
/.github/            @your-operator
```

`/.github/` covers the workflows and `CODEOWNERS` itself, so no change can quietly drop the
operator from it first. GitHub only *requests* a code owner's review unless the branch rule also
has **Require review from Code Owners** turned on: turn it on.

Changes to those files fail `verify` on purpose, unless signed by an operator key already on the
base branch (`.sops.yaml` and the policy), so they always reach the operator.
[First setup](../operator-guide.md#first-setup) explains the order to add them in.

**If merging deploys, make the deploy wait for `verify` too.** A required check stops a merge, but an
administrator can bypass it, and a push straight to the branch may skip it. Where a workflow deploys,
or moves the branch your deploy tool follows, make that job depend on this one, so a failure stops
the deploy however the change arrived:

```yaml
  deploy:
    needs: verify        # in the same workflow as the verify job
```

`render` on each host is the last line: it checks everything again with the keys pinned there.

## On any other CI

The same steps by hand: download the release, check it, run `verify --base`. Your CI job needs
`git`, `curl`, `cosign` v3 or later and the repository's full history.

```sh
set -eu
VERSION=1.1.0                                   # the release, pinned
FILE="mintmark_${VERSION}_linux_amd64.tar.gz"   # or linux_arm64, darwin_amd64, darwin_arm64
BASE=refs/remotes/origin/main                   # the branch being merged into, named in full
REPO=owner/name                                 # as the policy's repository: field says

mkdir -p /tmp/mintmark && cd /tmp/mintmark
for f in "$FILE" checksums.txt checksums.txt.sigstore.json; do
  curl -fLO "https://github.com/StudlySpud/mintmark/releases/download/v$VERSION/$f"
done
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/StudlySpud/mintmark/.github/workflows/release.yml@refs/tags/v$VERSION"
sha256sum --check --ignore-missing checksums.txt
tar -xzf "$FILE" mintmark
cd -

git fetch --no-tags origin "+refs/heads/main:$BASE"   # the base, if the clone lacks it
/tmp/mintmark/mintmark verify --base "$BASE" --repository "$REPO"
```

Name the base in full, as above. A short name such as `main` that also names a tag is refused,
since anyone who can push a tag could otherwise choose which keys CI trusts. A shallow clone is
refused too: fetch the full history.

## What it says

`verify` prints which secrets the change adds, rotates, re-keys, moves or deletes, and exits
`0` (verified), `1` (a check failed, with the reason) or `2` (could not
run, such as a shallow clone). `--json` gives the same as one JSON object. The checks and every
message are in [the verify reference](../reference/verify.md).

## Check it works

Open a pull request that changes nothing under your secret folders. Expected: the `verify` job
passes and its log starts with `mintmark vX.Y.Z (signature and checksum checked)` (on other CI,
with what `verify` prints), then lists no changes.

## Where to go next

- Files to copy (the workflow, `CODEOWNERS`, `.gitattributes`, a pre-commit hook):
  [integration examples](../../examples/integration/README.md).
- Adopting Mintmark in your repository, trust files first: [First setup](../operator-guide.md#first-setup).
- A CI failure you do not recognise: [If this happens](../operator-guide.md#if-this-happens).
- What `verify` checks and why: [How it works](../how-it-works.md#what-each-check-trusts).
- Every check and flag: [the verify reference](../reference/verify.md).
