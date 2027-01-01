<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/mintmark-lockup-dark.svg">
    <img alt="Mintmark" src="docs/assets/mintmark-lockup.svg" height="160">
  </picture>
</h1>

[![CI](https://github.com/StudlySpud/mintmark/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/StudlySpud/mintmark/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/StudlySpud/mintmark)](https://github.com/StudlySpud/mintmark/releases/latest)
[![License](https://img.shields.io/github/license/StudlySpud/mintmark)](LICENSE)

> *Mints secrets your agents can deliver but never read, each with a signed mark of origin.*

Mintmark is a small, self-hosted service for GitOps repositories that keep their secrets in
[SOPS](https://github.com/getsops/sops)-encrypted files. It generates new random secrets,
encrypts them to a deployment host's [age](https://age-encryption.org/) public keys, signs a
receipt, and hands back only ciphertext. An AI agent, a script or a person can then add a service
end to end without ever seeing a secret value or holding a key that could decrypt one.

A mint mark is the small stamp on a coin that shows which mint struck it. Mintmark's receipts do
the same for secrets.

## Why it exists

I run my home services from a Git repository: a compose file per Docker host, a SOPS-encrypted
`.env` beside it, and a deployment tool that decrypts it on the host. I want to be away from my
desk, see an app I like, tell an AI agent "add this app to my app server", and have it land end to
end.

An agent can already write the compose entry, open a pull request and watch CI. It falls over
at one step: **secrets**. Most apps need a session key, an encryption key or a database password,
and adding one to an encrypted file means decrypting it, with private keys that live only on
my computer or my hosts.

The constraints are not negotiable:

1. **The agent never handles a secret value.** Agent transcripts are stored, replayed and
   summarised; a secret that enters one must be treated as exposed.
2. **The agent never holds a decryption key**, and nothing it calls holds one on its behalf.
3. **Nothing is trusted on the agent's word.** The design must hold even if the agent is
   careless, prompt-injected or hostile.
4. **Git stays the source of truth.** A host can still be rebuilt from the repository and its
   private key.

These hold for an agent whose only access is a minting token, such as a cloud agent. An agent that
runs as you, where your operator key or age identity can be reached, has your powers, not an
agent's: keep agents apart from those keys ([how](docs/install/workstation.md#keep-agents-away-from-your-keys)).
Hardware key recommended.

## How it meets them

- **It writes a new file rather than editing one.** Adding a value to an existing SOPS file needs
  a private key; creating a new file needs only the hosts' public keys. So the minter creates one
  new encrypted file per secret, and holds no key that can decrypt anything. Each secret can then
  be added, rotated or removed on its own.
- **It generates every value itself.** A request names the secrets and their types, never their
  values, and the response holds only ciphertext. Nothing secret passes through the agent.
- **It makes ciphertext reviewable.** A reviewer can read a compose change, but not an encrypted
  file: nothing shows whether the minter made it or someone encrypted a value they chose. Each
  minted file comes with a signed receipt, and each hand-written one with the operator's seal.
  `mintmark verify` checks them in CI, and `mintmark render` checks them again on the deploy
  host, against keys pinned there by hand, before it decrypts anything. Human review of the
  readable parts is then enough.
- **Secrets that must never change, don't.** A key that encrypts stored data is minted with
  rotation forbidden; CI refuses a new value for it, and so does every deploy host, unless the
  operator signs an approval for that exact change.
- **Recipients come from the operator, never the request.** Who can decrypt is set in an
  operator-signed policy or the repository's `.sops.yaml`.
- **Post-quantum by default.** Hosts' keys are age's hybrid post-quantum keys, and a classic key
  is refused unless the operator signs a policy allowing it. Changing who can decrypt is one
  command for the operator, `mintmark rekey`: receipts bind a file's values, not its recipients, so
  they keep verifying. A new minter's signing key is post-quantum too.
- **The workflow barely changes.** The requester commits the files, CI checks them, and the
  host's deploy step becomes one command that verifies, decrypts with the host's own key and
  writes the `.env`.

## Try it in ten minutes

On Linux or macOS, with Mintmark and its tools installed ([workstation guide](docs/install/workstation.md),
steps 1 to 4) and its source checked out at the same release, the test kit runs the whole loop on your machine
with throwaway keys: it mints two secrets, verifies them, renders a host's `.env` and, with
Docker, starts a demo service that prints each name and "present", never a value.

```sh
examples/local/setup.sh --loop ~/mintmark-kit
```

[Getting started](docs/getting-started.md) walks the same loop step by step, then on one real
host.

## Get started

| Where it runs | What it does there | Guide |
|---|---|---|
| Your workstation | the operator signs, seals and approves; anyone can verify | [workstation](docs/install/workstation.md) |
| CI | `mintmark verify` checks every change to secret files | [CI](docs/install/ci.md) |
| The minter | `mintmark serve` mints for agents, holding no decryption key | [minter](docs/install/minter.md) |
| Each deploy host | `mintmark render` checks, decrypts and writes the `.env` | [deploy host](docs/install/deploy-host.md) |
| An agent | `mintmark mint` asks for secrets it never sees | [agent](docs/install/agent.md) |

## Documentation

- [Getting started](docs/getting-started.md): the day-1 path.
- [How it works](docs/how-it-works.md): the design as built, who holds which key, and the threat
  model.
- [Operator guide](docs/operator-guide.md): runbooks, opening with *If this happens*.
- [Agent skill](skills/mintmark/SKILL.md): what an agent needs to know to mint, for your
  repository's skills folder ([how](docs/install/agent.md#give-the-agent-the-skill)).
- [Reference](docs/reference/README.md): every command, file format and the API.
- [Releasing](docs/releasing.md): how releases are made and how to check one;
  [Upgrading SOPS](docs/upgrading-sops.md), for the maintainer.
- [History](docs/history/README.md): how Mintmark was designed and built.

## Versions

From 1.0, versions follow [Semantic Versioning](https://semver.org): commands, the API and file
formats keep working until the next major version. Only the latest release gets fixes. Each release's changes are in [CHANGELOG.md](CHANGELOG.md).

## Please read before relying on it

- **A personal project, shared as is.** No support, no security guarantees, no promised fixes.
- **Not independently audited.** Read the [threat model](docs/how-it-works.md#threat-model)
  before trusting it with anything that matters.
- **Built with AI assistance**, designed and reviewed by the author.

## What it is, and is not

Mintmark covers both kinds of secret a service needs:

- **Random secrets no person needs to know** (session-signing keys, encryption keys, internal
  passwords). An agent asks, the minter makes them, and no one ever sees the value.
- **Secrets a person already has** (a vendor's API token, an admin password you must type). The
  operator writes these on their own workstation with `mintmark edit`, which encrypts the file
  and seals it with their key. CI and each deploy host check the seal just as they check a receipt.

An agent can only ask for the first kind: nothing it sends can carry a value in.

It is not a secret store or a vault. The encrypted files live in your Git repository, and the minter
keeps no copy of a value, holds no key that could decrypt one, and never writes to your
repository: whoever asked commits what it is given. Decryption happens only where the keys already
are, on each deploy host and the operator's workstation, and `sops` does it.

## Security, contributing, license

To report a vulnerability, see [SECURITY.md](SECURITY.md); please do not open a public issue.
Issues are welcome. Pull requests are considered case by case, so open an issue first; a change
keeps the rules in [AGENTS.md](AGENTS.md). Licensed [Apache-2.0](LICENSE).
