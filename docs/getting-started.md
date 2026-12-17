# Getting started

This is the day-1 path: from nothing to a secret minted, verified and deployed. First on a
throwaway test kit on your own machine, which takes about ten minutes once Mintmark is installed and touches nothing
real; then on one real host. It covers only the everyday flow. When something is refused, the
message names what to read, and [If this happens](operator-guide.md#if-this-happens) has the rest.

## The idea in one paragraph

An agent asks the **minter** for a new secret by name and type, never by value. The minter
generates it, encrypts it to the deploy host's public keys, signs a **receipt**, and returns only
ciphertext. The agent commits the encrypted file and receipt. **CI** runs `mintmark verify`,
which checks every receipt without decrypting anything. On deploy, the host runs
`mintmark render`, which checks them again against keys pinned on the host, decrypts with the
host's own key and writes the app's `.env`. Nobody but the host ever sees the value.

## Part 1: the whole loop on a test kit

You need Linux or macOS with `git`, `curl` and `ssh-keygen`. Docker is optional: with it, the
last step starts a demo service.

**1. Install Mintmark and its tools.** Follow [the workstation guide](install/workstation.md),
steps 1 to 4. Expected: `mintmark version` prints the release.

**2. Get the kit.** The test kit is in Mintmark's source, at the same release:

```sh
gh repo clone StudlySpud/mintmark ~/mintmark-src -- --branch v0.1.1 --depth 1
```

(Once the repository is public, `git clone` works too.)

**3. Make a kit.** One command makes throwaway keys for three hosts and an operator, a Git
repository with a signed policy, and a minter with a token:

```sh
~/mintmark-src/examples/local/setup.sh ~/mintmark-kit
. ~/mintmark-kit/env.sh
~/mintmark-kit/minter.sh start
```

Expected: setup ends with `Done.`, and the minter starts on `127.0.0.1:8787`. Every key in the
kit is throwaway: never use one for anything real.

**4. Mint, as an agent would.** On a branch, ask for two secrets for the app `myapp` on the
host `app-host-01`: a session key that may be rotated, and a data key that must never change.

```sh
cd ~/mintmark-kit/repo
git switch -c add-myapp
MINTMARK_TOKEN=$(cat ../minter/token) mintmark mint --server http://127.0.0.1:8787 \
  --host app-host-01 --service myapp \
  --secret MYAPP_JWT_SECRET:base64 --secret MYAPP_DATA_KEY:hex \
  --rotation MYAPP_JWT_SECRET=allowed --rotation MYAPP_DATA_KEY=forbidden
git add -A && git commit -q -m "Mint myapp's secrets"
```

Expected: `minted 2 secrets for app-host-01/myapp`, the two files it wrote under
`hosts/app-host-01/secrets/myapp/`, and `receipt signatures: checked`. Beside each file is its
`.mint` receipt. Open one of each: ciphertext and a signed manifest, never a value.

**5. Check it, as CI would.** CI compares the change with the branch it merges into, and trusts
only that branch's keys:

```sh
mintmark verify --base refs/heads/main --repository local/infra
```

Expected: `verified`, with the two secrets listed as `added`. Merge the branch, as you would the pull
request:

```sh
git switch -q main && git merge -q add-myapp
```

Now try what an attacker, or a confused agent, might: give the data key a new value.

```sh
git switch -c rotate-data-key
MINTMARK_TOKEN=$(cat ../minter/token) mintmark mint --server http://127.0.0.1:8787 \
  --host app-host-01 --service myapp --secret MYAPP_DATA_KEY:hex \
  --rotation MYAPP_DATA_KEY=forbidden --replace
git add -A && git commit -q -m "Rotate the data key"
mintmark verify --base refs/heads/main --repository local/infra
```

Expected: it fails, saying `MYAPP_DATA_KEY` is `rotation: forbidden`, what would make it pass
on purpose, and the runbook for that. Every deploy host would refuse it too. Throw the branch
away: `git switch -q main && git branch -q -D rotate-data-key`.

**6. Deploy, as a host would.** The kit keeps `app-host-01`'s pinned keys and ledger under
`~/mintmark-kit/hosts/app-host-01/`. `loop.sh` pins the minter's key there, renders the `.env`
with the host's own age key, and, with Docker, starts a demo service that prints each variable's
name and `present`, never its value:

```sh
~/mintmark-kit/loop.sh
```

Expected: it ends with `MYAPP_JWT_SECRET present`, `MYAPP_DATA_KEY present` and
`Done: minted, verified, rendered and deployed.` Without Docker, it stops after render and says
so. The rendered file holds the two names (`cut -d= -f1 ~/mintmark-kit/hosts/app-host-01/deploy/myapp/.env`
shows them without their values) and is readable only by you. Run `loop.sh` again: nothing new
is minted, and the host renders the same values again.

When you are done: `~/mintmark-kit/minter.sh stop`, and delete `~/mintmark-kit`.

## Part 2: one real host

The same loop, for real, in this order. Each guide ends with a check that it worked.

1. **Your workstation and operator key:** [workstation](install/workstation.md), including
   *If you are the operator*.
2. **Your repository's trust files:** [First setup](operator-guide.md#first-setup), steps 1 to 5:
   the policy, `.sops.yaml`, your key, seals for existing hand-written secrets, and the CI
   check.
3. **CI:** [the CI guide](install/ci.md). Expected: a pull request runs `verify` and passes.
4. **The minter:** [the minter guide](install/minter.md). Expected: healthy, ready, and its key in
   `.mintmark/allowed_signers`.
5. **The host:** [deploy hosts](install/deploy-host.md). Expected: the first render runs with
   `--init-ledger` and lists the host's secrets.
6. **An agent:** a token from [Issuing a token](operator-guide.md#issuing-a-token), then
   [the agent guide](install/agent.md). Expected: a dry run, then a real mint in a pull request
   that CI passes, merged and deployed by the host's next render.

That is the whole everyday flow: agents mint, CI verifies, hosts render.

## Where to go next

- How it fits together, and what it protects against: [How it works](how-it-works.md).
- Something was refused or failed: [If this happens](operator-guide.md#if-this-happens).
- Every command, file format and API: [the reference](reference/README.md).
- The test kit in detail (TLS, the hardened container): [the test kit reference](reference/test-kit.md).
