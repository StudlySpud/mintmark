<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/mintmark-lockup-dark.svg">
    <img alt="Mintmark" src="docs/assets/mintmark-lockup.svg" height="160">
  </picture>
</h1>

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

## How it meets them

- **It writes a new file rather than editing one.** Adding a value to an existing SOPS file needs
  a private key; creating a new file needs only the hosts' public keys. So Mintmark creates one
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
  is refused unless the operator signs a policy allowing it. Changing who can decrypt a file is
  an ordinary `sops updatekeys`: receipts bind a file's values, not its recipients, so they keep
  verifying.
- **The workflow barely changes.** The requester commits the files, CI checks them, and the
  host's deploy step becomes one command that verifies, decrypts with the host's own key and
  writes the `.env`.

## Status

**Under construction.** The design is in [docs/product-spec.md](docs/product-spec.md), and its
milestones (section 14) are the build order. Built so far:

- **Milestone 2:** the `mintmark/v1` receipt format and **`mintmark verify`**, which checks a
  repository's secret files in CI.
- **Milestone 3:** the operator's side: a signed **policy**, signed `.sops.yaml`, **seals** for
  hand-written secret files, signed **approvals** for deliberate changes, and the commands that
  make them (`policy check`, `sign`, `seal`, `accept`, `edit`, `rekey`, `move`). See
  [the operator's side](#the-operators-side) and the
  [operator guide](docs/operator-guide.md).
- **Milestone 4:** **the minter**, `mintmark serve`: an agent with an API token asks for secrets
  over HTTP and gets back encrypted files and signed receipts that `verify` accepts. With it,
  API tokens (`mintmark token`) and the minter's signing key. See
  [running the minter](#running-the-minter).
- **Milestone 5:** the minter **hardened for operation**: native TLS with certificate reload, or
  a reverse proxy; rate limits, timeouts and connection caps; configuration and trust files
  reloaded without a restart; `/healthz`, `/readyz` and `mintmark healthcheck`; an audit record
  of every mint and admin change; API discovery for agents (`/v1/hosts`, `/v1/types`,
  `/v1/openapi.json`); and `mintmark minter-status` to check what the minter has loaded.

- **Milestone 6:** the whole loop. **`mintmark mint`**, the agent's client, mints into a Git
  checkout without the agent seeing a value; **`mintmark render`** on each deploy host verifies
  the files against keys pinned on the host and writes the `.env`; a **host ledger** stops a
  `rotation: forbidden` secret changing, or an old value coming back, without a deliberate
  approval; a **secrets index** per folder makes a rotation redeploy; `mintmark trust add` pins
  the minter's key on a host; and the operator can approve deleting a forbidden secret and vouch
  for files after the minter's key may have been copied. See
  [minting as an agent](#minting-as-an-agent) and [deploying](#deploying-with-mintmark-render).

The exact formats and commands as built are in
[docs/reference/](docs/reference/README.md).

## Checking a repository with `mintmark verify`

`mintmark verify` checks every SOPS-encrypted file in a repository against its signed receipt,
or, for a hand-written file, its operator seal. It
never decrypts, needs no private key and makes no network connection. There are no releases
yet; build it with Go from a checkout: `go build -o mintmark ./cmd/mintmark`.

The repository's trust files are all reviewed by the operator (`CODEOWNERS`):

- `.sops.yaml`, as SOPS already uses it: which age recipients each path is encrypted to.
- `.mintmark/allowed_signers`: the minter's public signing key, under the minter's name. One
  line per minter, as the minter prints it:

  ```text
  mint-01 namespaces="mintmark/v1" ssh-ed25519 AAAAC3Nz...
  ```

  A receipt verifies only if its `minted_by` names an entry whose key signed it. To retire a
  key on schedule, add `valid-before="20270101000000Z"` (always UTC, ending in `Z`): receipts
  minted before then keep verifying. If a key may be **stolen**, remove its line instead: a thief
  can sign any date. The full rules are in
  [docs/reference/allowed-signers.md](docs/reference/allowed-signers.md).
- `.mintmark/operator_signers`: the operator's public keys, which sign the policy, `.sops.yaml`,
  seals and approvals ([the operator's side](#the-operators-side)). Without it, `verify` says the
  operator check was skipped, and any seal or approval fails.
- `.mintmark/policy.yaml` and its signature, when the policy is kept in the repository.

### In CI

Run it on every pull request with `--base`, so that trust files are read from the branch being
merged into, never from the change itself, and so that a secret marked `rotation: forbidden`
cannot be given a new value. It needs the base branch's history:

```yaml
- uses: actions/checkout@<commit> # pin by commit
  with:
    fetch-depth: 0 # verify --base reads the base branch
- run: mintmark verify --base "refs/remotes/origin/${{ github.base_ref }}" --repository "$GITHUB_REPOSITORY"
```

Name the base in full, as above. A short name such as `main` that also names a tag is refused as
ambiguous, since Git would otherwise pick the tag, and anyone who can push a tag could then choose
which keys CI trusts.

It prints which secrets the change adds, rotates, re-keys, moves or deletes, and exits 0
(verified), 1 (a check failed, with the reason) or 2 (could not run, such as a shallow clone).
A change to a trust file fails, for the operator to review and merge deliberately: make such
changes in a pull request of their own. The exception is `.sops.yaml` and the policy: a change to
either passes when it is signed by an operator key already on the base branch, so a re-key or a
new host goes through CI like any other change. Changes to `allowed_signers` or
`operator_signers` always need the operator. `--json` gives the
same as one JSON object. Details: [docs/reference/verify.md](docs/reference/verify.md).

### By hand

A receipt can be checked with standard tools, without Mintmark:

```bash
r=hosts/app-host-01/secrets/myapp/MYAPP_JWT_SECRET.env.sops.mint
sed '/^$/,$d' "$r" > manifest                  # the signed part
sed '1,/^$/d' "$r" > signature                 # the signature
m=$(sed -n 's/^minted_by: //p' manifest)       # the minter it claims
ssh-keygen -Y verify -f .mintmark/allowed_signers -I "$m" -n mintmark/v1 -s signature < manifest
grep -vE '^sops_age__list_[0-9]+__map_(recipient|enc)=' "${r%.mint}" | sha256sum
# compare with content_sha256 in the manifest
```

Minted files are SOPS dotenv files named `*.env.sops`. SOPS guesses a file's format from its
extension, so tell it: `sops decrypt --input-type dotenv --output-type dotenv FILE`, and
`--input-type dotenv` for
`sops updatekeys`. Re-keying with `sops updatekeys` keeps every receipt valid, because a
receipt covers a file's values, not its recipients.

## The operator's side

The operator is the person who decides which hosts exist and who can decrypt their secrets. They
sign those decisions with an **operator key**: an SSH key, best kept on a security key so every
signature needs a touch. Mintmark never opens it: it runs `ssh-keygen`, which finds the key in
`ssh-agent`, on the security key or in its file. An operator key is never the minter's signing
key, and `verify` refuses a key listed as both.

- **The policy** (`.mintmark/policy.yaml`) lists the hosts and where their recipients come from.
  `mintmark policy check` checks it against `.sops.yaml`; `mintmark sign` checks it again and
  signs both files. The minter refuses an unsigned policy.
- **Seals** let hand-written secret files (an SMTP password, a vendor token), of any SOPS format,
  pass `verify`: `mintmark seal` signs a file's content hash, and its variable names for a dotenv
  file, after checking it as `verify` would. To adopt Mintmark in a repository that already has
  such files, seal them all once with `mintmark seal --all`. Edit one later with
  `mintmark edit`, which runs `sops edit` and seals it again.
- **Approvals** let a secret marked `rotation: forbidden` change on purpose, or a rotation be
  rolled back: `mintmark accept` signs exactly that change, from one content hash to another.
- **Re-keying and moving:** after editing `.sops.yaml`, `mintmark rekey` signs it and re-keys
  exactly the files whose recipients changed; `mintmark move` moves a service's secrets to
  another host. Both can be run again safely after an interruption.

### Where the policy lives

Either **in the repository** at `.mintmark/policy.yaml`, where every command finds it and CI
checks its signature on every change (recommended), or **elsewhere**, beside a minter installed
by hand: then set `MINTMARK_POLICY=<file>` on your workstation, or pass `--policy`, and give
`verify` in CI `--policy <file>` if it can reach it. `verify` never reads `MINTMARK_POLICY`, so
CI's answer never depends on a workstation setting. Kept elsewhere, CI cannot see an older
signed policy or `.sops.yaml` being put back; only the minter's serial check can.

### Checking signatures by hand

A seal, like a receipt, can be checked with standard tools:

```bash
s=hosts/app-host-02/.env.sops.seal
sed '/^$/,$d' "$s" > manifest
sed '1,/^$/d' "$s" > signature
ssh-keygen -Y verify -f .mintmark/operator_signers -I "$(sed -n 's/^sealed_by: //p' manifest)" \
  -n mintmark-seal/v1 -s signature < manifest
grep -vE '^sops_age__list_[0-9]+__map_(recipient|enc)=' "${s%.seal}" | sha256sum   # dotenv
sha256sum "${s%.seal}"                                                           # other formats
# compare with content_sha256 in the manifest
```

An approval the same way, with `accepted_by` and `-n mintmark-accept/v1`. The policy and
`.sops.yaml` carry no name, so find the signer from the signature:

```bash
ssh-keygen -Y verify -f .mintmark/operator_signers \
  -I "$(ssh-keygen -Y find-principals -f .mintmark/operator_signers -s .mintmark/policy.yaml.sig)" \
  -n mintmark-policy/v1 -s .mintmark/policy.yaml.sig < .mintmark/policy.yaml
```

(`-n mintmark-sops/v1` for `.sops.yaml.sig`.) One difference: `ssh-keygen -Y verify` accepts a
security-key signature made without a touch, and Mintmark refuses one. So `verify` is stricter
than the hand check, never looser.

### Trying it locally

`examples/local/setup.sh <dir>` makes a throwaway setup in one directory: keys, a signed policy
and `.sops.yaml`, a test repository with a sealed file per host, and a minter with a token for
every host. It needs the tools `scripts/install-tools.sh` installs, `curl`, and the built
`mintmark` on `PATH`. Add `--tls` for a minter that serves HTTPS with a throwaway certificate
authority (`curl --cacert ~/mintmark-kit/minter/tls/ca.crt https://127.0.0.1:8787/...`).

```bash
examples/local/setup.sh --loop ~/mintmark-kit
```

`--loop` then runs the whole loop with the kit (`~/mintmark-kit/loop.sh`, which can be run again):
it pins the minter's key on a host, mints two secrets with `mintmark mint`, runs `verify`, renders
the host's `.env` with `mintmark render`, and starts a demo service with it under Docker Compose,
which prints each name and "present" (never a value). Without Docker it stops after `render`.
To mint by hand instead:

```bash
. ~/mintmark-kit/env.sh && ~/mintmark-kit/minter.sh start
MINTMARK_TOKEN=$(cat ~/mintmark-kit/minter/token) mintmark mint --server http://127.0.0.1:8787 \
  --repo ~/mintmark-kit/repo --host app-host-01 --service myapp \
  --secret MYAPP_JWT_SECRET:base64 --rotation allowed
```

`container.sh up` runs the same minter in its hardened container. The [operator guide](docs/operator-guide.md) has a runbook for every
operator task, and each can be followed against the kit.

## Running the minter

The minter is the same binary, run as `mintmark serve`, in a container: one per environment,
reachable only by the agents that mint. Build the image from a checkout
(`docker build -t mintmark .`; published images come later) and run it hardened, as section 7.4
of the product spec shows for compose:

```bash
docker run -d --name mintmark --read-only --tmpfs /tmp:size=16m,noexec,nosuid,nodev \
  --cap-drop ALL --security-opt no-new-privileges --ulimit core=0 \
  --memory 256m --memory-swap 256m \
  -v /srv/mintmark/config:/config:ro -v /srv/mintmark/repo:/repo:ro \
  -v mintmark-data:/data -p 127.0.0.1:8080:8080 \
  mintmark serve --policy /repo/.mintmark/policy.yaml
```

- **Configuration** is `/config/mintmark.yaml` (`name`, `repository`, and optionally `listen`,
  `tls`, `trusted_proxies`, `limits`, `log`; [reference](docs/reference/mintmark-config.md)).
  The repository is mounted read-only at `/repo`, so the minter reads the signed policy and
  `.sops.yaml` from it (the policy's `sops_config_file` is `/repo/.sops.yaml` in the examples).
  Mount directories, not single files: the minter checks its files every 30 seconds (or at once
  on `SIGHUP`) and loads changed ones without a restart, which a replaced file under a
  single-file mount would hide. The minter starts **not ready** and logs why
  until it trusts an operator key (`docker exec mintmark mintmark operator-key add ...`) and has
  a validly signed policy and `.sops.yaml`.
- **Its signing key** is generated on first start. `docker exec mintmark mintmark signing-key
  show` prints the line to add to `.mintmark/allowed_signers`, so CI can check its receipts.
- **Tokens:** `docker exec mintmark mintmark token create --name agent-cloud --hosts
  app-host-01` issues one, shown once, for the named hosts only. `token list`, `token rotate`
  and `token revoke` manage them; **`token revoke --all` is the emergency stop**, effective from
  the next request.
- **Minting:** agents run `mintmark mint` ([below](#minting-as-an-agent)), which calls
  `POST /v1/mint` with `Authorization: Bearer <token>`
  ([API reference](docs/reference/mint-api.md)). The requester commits the files and receipts
  it gets back; CI's `verify --base` checks them.
- **TLS:** either let the minter serve HTTPS itself (`tls: { cert_file, key_file }`; a renewed
  certificate is loaded without a restart), or put it behind a reverse proxy and list the proxy
  in `trusted_proxies`. Both are equally supported. If agents reach it from the internet,
  forward only `/v1/*`: the health endpoints are for your own network.
- **Discovery:** with its token, an agent can ask `GET /v1/hosts` (the hosts it may mint for and
  where their files go) and `GET /v1/types`; `GET /v1/openapi.json` describes the whole API.
- **Health and monitoring:** `/healthz` answers while the process runs; `/readyz` says whether
  it can mint, which policy and `.sops.yaml` it has loaded, and any warnings (a certificate
  expiring, the audit file large or not writable). The image's `HEALTHCHECK` runs
  `mintmark healthcheck`, so Docker and Komodo show it healthy only when ready. After a re-key,
  `mintmark minter-status --server <address>` says whether the minter has loaded the new files.
- **Limits and the audit record:** each token, all tokens together, and failed logins per
  address are rate limited (`limits`); requests and connections are capped. Every mint and
  admin change is recorded in `/data/audit.jsonl`, and refused attempts in
  `/data/attempts.jsonl`, never with a value or token.
- **Its host:** the minter holds each value in memory for an instant. The flags above turn off
  crash dumps and swap for the container (`--memory` equal to `--memory-swap`). Some hosts
  ignore the swap limit silently: check that
  `docker exec mintmark cat /sys/fs/cgroup/memory.swap.max` prints `0` (the operator guide's
  "The minter's host" has the details). Without a container, or where that check fails, turn
  swap off on the host or encrypt it. Root on the host can read the minter's
  memory, so treat the host like any that holds credentials.

The [operator guide](docs/operator-guide.md) has the full first setup, how to run the minter
behind proxies and monitor it, and runbooks for issuing, rotating and revoking tokens, reloading
files, replacing the TLS certificate and replacing the minter's signing key.

## Minting as an agent

An agent with a token mints into its Git checkout with one command, and never sees a value:

```bash
export MINTMARK_URL=https://mint.example.com MINTMARK_TOKEN=...   # set by the platform, not the agent
mintmark mint --host app-host-01 --service myapp \
  --secret MYAPP_DATA_KEY:hex:32 --secret MYAPP_JWT_SECRET:base64 \
  --rotation MYAPP_DATA_KEY=forbidden --rotation MYAPP_JWT_SECRET=allowed
git add -A && git commit -m "Mint myapp's secrets"
```

It writes each secret file and its receipt at the paths the minter's policy gives, updates the
folder's `mintmark.index`, and checks every receipt's signature against the checkout's
`.mintmark/allowed_signers` before writing anything. `--replace` rotates existing secrets,
`--dry-run` asks the minter to check the request, `--json` prints a result a program can read,
and `--list-hosts` / `--list-types` show what the token may mint. It refuses plain `http://` to
another machine unless `--allow-http` (or `MINTMARK_ALLOW_HTTP=1`) is given, and then warns;
`--ca-file` (or `MINTMARK_CA_FILE`) adds a private CA. The token is never a flag: `MINTMARK_TOKEN`
or `--token-file`. Set the URL, token, CA and proxy variables in the platform's setup, where the
agent cannot change them ([reference](docs/reference/mint-client.md)).

## Deploying with `mintmark render`

On each deploy host, `mintmark render` replaces any decrypt script. It verifies every secret file
under a folder against keys **pinned on the host** (`/etc/mintmark/allowed_signers` and
`operator_signers`, never files from the repository), checks each against the host ledger
(`/var/lib/mintmark/ledger.json`), decrypts with `sops` and the host's age key, and writes one
`.env`, mode `0600`. If anything is wrong it writes nothing and exits non-zero, so the deploy stops
and the running containers keep their old configuration.

```bash
mintmark render --dir hosts/app-host-01 --service myapp --out /srv/myapp/.env
docker compose --project-directory /srv/myapp up -d
```

Setting a host up is three commands, once: `mintmark trust add` pins the minter's key after you
check its fingerprint, `mintmark trust add-operator` pins yours, and the first render runs with
`--init-ledger`. The [operator guide](docs/operator-guide.md#adding-a-host) has the steps, and
[A deploy was refused](docs/operator-guide.md#a-deploy-was-refused) the two ways through a
deliberate change (an approval in the repository, or `mintmark ledger accept` on the host).

**With Komodo:** one stack per app, its compose file in the app's folder below the host's folder
(run directory `hosts/app-host-01/myapp`). Each stack's pre-deploy command, run in the run
directory, is

```bash
mintmark render --dir .. --service myapp --out mintmark.env
```

`--dir` is the host's folder and `--service` keeps other apps' secrets out. Add `mintmark.env` as
an additional env file with tracking off: a tracked env file is read and stored by Komodo and
shown in its UI, which would put every decrypted value there. (Komodo keeps its own `.env` for the
stack's Environment, passed last, so set no minted name there.) Track `../secrets/mintmark.index` so a new or rotated secret redeploys the stack,
and list `mintmark.env` and `*.mintmark-tmp-*` in `.gitignore`. `mintmark`, `sops` (on `PATH`),
the pinned keys, the ledger and the host's age key are mounted into the Periphery container; the
operator guide's [Deploying with render](docs/operator-guide.md#deploying-with-render) has the
mounts and every step, including starting the ledger.

**With any other tool** (a shell script, cron, Ansible): `git pull --ff-only`, `mintmark render`,
then `docker compose up -d`, stopping at the first failure. Run `render` as the same user as
Compose, and keep `--out` outside the checkout or ignored by Git (its name and `*.mintmark-tmp-*` in
`.gitignore`).

## Please read before relying on it

- **A personal project, shared as is.** No support, no security guarantees, no promised fixes.
- **Not independently audited.** Read the threat model (product spec, section 9) before trusting
  it with anything that matters.
- **Built with AI assistance**, designed and reviewed by the author.

## What it is, and is not

Mintmark creates **random secrets no person needs to know**: session-signing keys, encryption
keys, internal passwords. It does not handle secrets issued by someone else (a vendor's API token)
or secrets a person must type (an admin password). It never decrypts, never stores a value, and
never writes to your repository: the requester commits what it is given, CI and each deploy host
verify it, and the host decrypts as it always has.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). Please do not open a public issue.

## Contributing

Issues are welcome. Pull requests may or may not be accepted; it is a personal project. See
[AGENTS.md](AGENTS.md) for how the project is built and the rules any change must keep.

## License

[Apache-2.0](LICENSE).
