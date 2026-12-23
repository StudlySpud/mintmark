# Setting up an agent to mint

An agent (an AI coding agent, a script, a person) mints secrets into its Git checkout with one
command, `mintmark mint`, and never sees a value: the minter generates each one and returns only
ciphertext and signed receipts. The agent commits them and opens a pull request, and CI checks
them. This guide gives an agent what it needs: the `mintmark` binary, the minter's address and a
token.

## What the agent needs

- **`mintmark`** on its `PATH`. It needs no `sops`, no age key and no operator key to mint.
- **`MINTMARK_URL`**, the minter's address, for example `https://mint.example.com`.
- **A token** for the hosts it may mint for, from
  [Issuing a token](../operator-guide.md#issuing-a-token). Give each agent its own, for only the
  hosts it needs, so you can revoke one without the others.
- **A checkout of your repository** with `.mintmark/allowed_signers` in it: `mint` checks every
  receipt against it before writing anything.

Set the address, the token and any CA in the platform's settings, where the agent cannot change
them, never in a prompt or a file in the repository. The token is never a flag: `mint` reads
`MINTMARK_TOKEN` or `--token-file`.

On a machine of your own, install `mintmark` as [on your workstation](workstation.md), steps 1
to 3, and set the two variables in the agent's environment.

## Give the agent the skill

Mintmark ships an agent skill, `skills/mintmark/SKILL.md`, in each release archive and in its
source. It teaches an agent what the command cannot: when not to mint, how to choose names, types
and `rotation`, how to map secrets in the compose file, the rules (commit exactly as written,
never decrypt) and what each error means. Copy the `mintmark` folder, with `SKILL.md` in it, into
your repository's agent skills folder (for Claude Code, `.claude/skills/mintmark/`), or add it in
the platform's skill settings. Take it from the same release as the binary you install, and
update both together.

## In a cloud agent environment

Cloud agents such as Claude Code on the web run each session in a fresh machine built from an
*environment*: a setup script that installs tools, environment variables, and a network
allowlist. Set three things there.

### 1. A setup script that installs `mintmark`

The setup script runs as root before the session starts. This one installs one pinned release,
and refuses it unless both checks pass:

```bash
#!/bin/bash
set -euo pipefail
VERSION=1.0.0                                   # pinned: change it on purpose
ARCH=$(dpkg --print-architecture)               # amd64 or arm64
FILE="mintmark_${VERSION}_linux_${ARCH}.tar.gz"
BASE="https://github.com/StudlySpud/mintmark/releases/download/v$VERSION"
COSIGN=3.1.7

work=$(mktemp -d) && cd "$work"
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/v$COSIGN/cosign-linux-$ARCH"
case "$ARCH" in                                 # cosign's own checksums, from its release page
amd64) sum=51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe ;;
arm64) sum=c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977 ;;
esac
echo "$sum  cosign-linux-$ARCH" | sha256sum --check
install -m 0755 "cosign-linux-$ARCH" /usr/local/bin/cosign
for f in "$FILE" checksums.txt checksums.txt.sigstore.json; do curl -fsSLO "$BASE/$f"; done
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/StudlySpud/mintmark/.github/workflows/release.yml@refs/tags/v$VERSION"
sha256sum --check --ignore-missing checksums.txt
tar -xzf "$FILE" mintmark
install -m 0755 mintmark /usr/local/bin/mintmark
mintmark version
```

The script checks cosign's own download against its pinned checksum first, so the tool that
checks Mintmark is itself the one you meant. When you change `COSIGN`, take the new sums from
`cosign_checksums.txt` on cosign's release page.

### 2. The token, so the agent never holds it

Two ways, best first:

- **A network secret** (where the platform offers it; on Claude Code on the web, the environment's
  *Network secrets*): type *Bearer*, host your minter's hostname, value the token. The platform's
  proxy adds `Authorization: Bearer <token>` to each request to the minter as it leaves the
  session, so the token is never in the session at all. Leave `MINTMARK_TOKEN` unset: `mint`
  then sends no header of its own.
- **An environment variable**, `MINTMARK_TOKEN=<token>`, beside `MINTMARK_URL`. Simpler, but the
  agent and anyone who can use the environment can read it. That is acceptable, since a token can
  only ask for new random secrets for its own hosts, never read one, and every mint is reviewed
  in a pull request; but revoke it at once if it leaks
  ([Revoking a token](../operator-guide.md#revoking-a-token)).

Either way, set `MINTMARK_URL=https://mint.example.com` as an environment variable.

### 3. The network allowlist

Add to the environment's allowed domains:

- **your minter's hostname** (`mint.example.com`), even with a network secret for it;
- **`tuf-repo-cdn.sigstore.dev`**, where cosign fetches Sigstore's trust root to check the
  release's signature.

GitHub's release downloads are usually allowed already. The minter's route from the internet
should forward only `/v1/*` ([the minter guide](minter.md#what-the-internet-may-reach)).

## The command, not the API

Agents should mint with `mintmark mint`, not by calling the minter's HTTP API themselves:

```bash
mintmark mint --host app-host-01 --service myapp \
  --secret MYAPP_JWT_SECRET:base64 --rotation allowed
git add -A && git commit -m "Mint myapp's secret"
```

The command checks every receipt's signature against the checkout's `allowed_signers`, writes
each file and receipt where the policy says, updates the folder's `mintmark.index` (so the host
redeploys), and refuses to overwrite an existing secret unless told to rotate it.

A direct API call is still **safe**: the minter enforces the token, the signed policy and value
generation whoever calls it, so no caller can choose a value, a recipient or a host it may not
mint for. What it skips are the command's local checks. A file written to the wrong place, an
index not updated, or a receipt that does not match is then caught by CI when the pull request
is checked, rather than before the commit. The API is in [the mint API
reference](../reference/mint-api.md), and `GET /v1/openapi.json` describes it.

## Check it works

In a session (or on the machine), with a checkout of your repository:

```bash
mintmark version
mintmark mint --list-hosts
mintmark mint --host app-host-01 --service myapp --secret MYAPP_TEST_SECRET:base64 \
  --rotation allowed --dry-run
```

Expected: the version you pinned; the hosts the token may mint for; and the dry run's answer that
the request is valid, with nothing written. Then a real mint, committed in a pull request, passes
CI's `verify`.

## Where to go next

- Every flag of `mint` and its exit codes: [the mint client reference](../reference/mint-client.md).
- A mint was refused, or CI failed on a mint: [If this happens](../operator-guide.md#if-this-happens).
- How the pieces fit: [How it works](../how-it-works.md).
