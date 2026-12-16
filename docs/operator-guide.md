# Operator guide

Runbooks for the operator: the person who holds the operator key, signs the policy and
`.sops.yaml`, seals hand-written secret files and approves deliberate changes. Each runbook says
when to use it, what you need, the exact commands, what each step changes, what to commit, how
CI and the hosts react, how to tell it worked, and what to do if it stops halfway (product spec
F80).

Every command here that changes files can be run with `--dry-run` first, and asks before it changes
anything unless given `--yes`. Every command that changes the repository finishes by running
`mintmark verify`, and running it again after an interruption is safe.

Examples use the hosts `app-host-01`, `app-host-02` and `lab-host` of the
[local test kit](#trying-it-locally). This guide covers the operator's workstation, CI, the
minter (`mintmark serve`) with native TLS, reload, health checks and the audit record, and the
deploy hosts (`mintmark render` and the host ledger).

Day to day, none of the recovery runbooks below are needed: an agent mints, CI verifies, and each
host renders on deploy. They are there for the rare day something is refused or a key may have
leaked, and each one is written to be followed start to finish without help.

## Contents

- [Before you start](#before-you-start)
  - [Your operator key](#your-operator-key)
  - [Where the policy lives](#where-the-policy-lives)
  - [Trying it locally](#trying-it-locally)
  - [The minter's host](#the-minters-host)
- [Running the minter](#running-the-minter)
  - [HTTPS: native TLS or a reverse proxy](#https-native-tls-or-a-reverse-proxy)
  - [What the internet may reach](#what-the-internet-may-reach)
  - [Behind a chain of proxies](#behind-a-chain-of-proxies)
  - [Monitoring](#monitoring)
  - [The audit record](#the-audit-record)
- [First setup](#first-setup)
- [Adding a host](#adding-a-host)
- [Deploying with render](#deploying-with-render)
- [A deploy was refused](#a-deploy-was-refused)
- [Rebuilding a host](#rebuilding-a-host)
- [Updating the minter after a re-key](#updating-the-minter-after-a-re-key)
- [Reloading configuration and trust files](#reloading-configuration-and-trust-files)
- [Replacing the TLS certificate](#replacing-the-tls-certificate)
- [Editing a hand-written secret](#editing-a-hand-written-secret)
  - [Choosing a hand-written value](#choosing-a-hand-written-value)
- [Adding or retiring an operator key](#adding-or-retiring-an-operator-key)
- [Replacing an operator key](#replacing-an-operator-key)
- [Revoking a compromised operator key](#revoking-a-compromised-operator-key)
- [Adding or replacing the master key](#adding-or-replacing-the-master-key)
- [Issuing a token](#issuing-a-token)
- [Rotating a token](#rotating-a-token)
- [Revoking a token](#revoking-a-token)
- [Replacing the minter's signing key](#replacing-the-minters-signing-key)
- [Recovering an unreadable token store](#recovering-an-unreadable-token-store)
- [Moving a service](#moving-a-service)
- [Approving a forbidden rotation](#approving-a-forbidden-rotation)
- [Deleting a forbidden secret or retiring a service](#deleting-a-forbidden-secret-or-retiring-a-service)
- [Reusing a name a secret moved away from](#reusing-a-name-a-secret-moved-away-from)

## Before you start

### Your operator key

The operator key is an SSH key. Mintmark never reads it: it runs `ssh-keygen -Y sign`, which uses
the key file or your `ssh-agent`. A security key is best, because every signature then needs a
touch and the key cannot be copied (F39):

```bash
ssh-keygen -t ed25519-sk -f ~/.ssh/mintmark-operator     # or: -t ecdsa-sk, or plain -t ed25519
export MINTMARK_OPERATOR_KEY=~/.ssh/mintmark-operator      # or pass --key to each command
```

Your operator key is never your minter's signing key, and Mintmark refuses a key listed as both
(invariant 7).

To re-key, move or edit secret files you also need an age identity that can decrypt them: one of
the policy's `operator_recipients`. `sops` finds it itself (for example through
`SOPS_AGE_KEY_FILE`); Mintmark never reads it.

You are trusted in three places, kept in step by the runbooks below:

| Where | File | Used by |
|---|---|---|
| The minter | `/data/operator_signers` in its container (`mintmark operator-key`) | the minter, to accept the policy and `.sops.yaml` |
| Each deploy host | `/etc/mintmark/operator_signers`, pinned by hand (`mintmark trust add-operator`) | `render` and `ledger accept` |
| The repository | `.mintmark/operator_signers` | `mintmark verify` in CI, read from the base branch |

Each entry carries a name (`--name`). The minter shows the name of the key that signed its
loaded policy and `.sops.yaml` to every token holder, in `GET /v1/hosts`, so use a role name such
as `operator` or `alice`, not an email address.

### Where the policy lives

The policy says which hosts exist and who can decrypt their files (F38). There are two ways to
keep it; pick one per repository.

- **In the repository, at `.mintmark/policy.yaml` (recommended).** Nothing to set: every command
  finds it, and CI checks its signature and runs `policy check` on every change. A change to it
  passes CI when it is signed by an operator key already on the base branch.
- **Elsewhere**, for example beside a minter you installed by hand. On your workstation set
  `MINTMARK_POLICY=/path/to/policy.yaml` (read by `policy check`, `sign`, `rekey` and `move`), or
  pass `--policy` to each command. `mintmark verify` never reads `MINTMARK_POLICY`, so that CI's
  answer never depends on a workstation setting, and CI leaves the policy out of its checks.

  > **Warning: this protects you less.** With no policy in the repository, CI cannot tell
  > whether `.sops.yaml` is the one you last signed. A pull request that restores an older,
  > validly signed `.sops.yaml` from Git history (for example one that still lists a key removed
  > because it leaked) passes CI. Only the minter refuses it, when it next loads `.sops.yaml`, and
  > until then the change can be merged and reach hosts through `render`. CI also cannot check
  > the policy's own rules, signature or repository. `verify --base` refuses a `--policy` outside
  > the repository, since it has no base copy to compare it with. Keep the policy in the
  > repository unless you have a reason not to, and if you keep it elsewhere, review every
  > `.sops.yaml` change by hand.

Every command prints the policy it used, so a stale copy cannot go unnoticed.

### Trying it locally

`examples/local/setup.sh <dir>` makes a throwaway setup in `<dir>`, outside any repository:
age keys for three hosts, the operator and a master key; an operator SSH key; a Git repository
with a signed policy and `.sops.yaml` and a sealed hand-written file per host; and a minter
(`minter/`) with its configuration, signing key, data directory trusting the operator key, and
an API token in `minter/token` for all three hosts. It needs the tools
`scripts/install-tools.sh` installs, plus `curl` and the built `mintmark` on `PATH`.

```bash
examples/local/setup.sh ~/mintmark-kit
. ~/mintmark-kit/env.sh && cd ~/mintmark-kit/repo
mintmark verify
~/mintmark-kit/minter.sh start      # the minter on 127.0.0.1:8787
```

Then mint with `curl` as an agent would, commit the file and receipt it returns, and run
`mintmark verify` again. `~/mintmark-kit/container.sh up` runs a second minter from the locally
built image under `docker compose`, with the same protections as production (read-only root,
no core dumps, no swap), on 127.0.0.1:8788. [The test kit reference](reference/test-kit.md) has
the details.

With `--tls`, the local minter serves HTTPS with a throwaway certificate authority
(`minter/tls/ca.crt`), and `minter.sh renew` and `minter.sh reload` walk a certificate renewal.
It refuses to run over an existing kit; `--fresh` deletes the kit and starts again. Its keys are
throwaway: never use them for anything real. Every runbook below can be followed against it.

### The minter's host

For the instant between making a value and encrypting it, the minter holds it in memory. It
overwrites the buffers it owns afterwards, but that is best effort: Go and SOPS keep copies it
cannot overwrite until the memory is reused. So the protection is that nothing can read the
minter's memory or write it to disk:

- **Crash dumps** are off. The minter turns them off itself at startup and makes itself
  non-dumpable, so other processes, even of the same user, cannot attach to it or read its
  memory. Keep `ulimits: { core: 0 }` in compose anyway.
- **Swap** is off for the container. Give it a memory limit with an equal memory-plus-swap
  limit, so none of its memory is ever swapped to disk:

  ```yaml
      mem_limit: 256m
      memswap_limit: 256m      # equal to mem_limit: no swap
  ```

  or, with plain Docker, `docker run --memory 256m --memory-swap 256m ...`. 256 MB is ample: the
  minter idles at about 50 MB (its own working memory about 15 MB). Raise both together if the log shows it was killed for memory under
  many concurrent mints. If you run the binary without a container, turn swap off on the host or
  use encrypted swap.

  Some hosts ignore the swap limit without telling a deploy tool. Check once after deploying:
  `docker exec mintmark cat /sys/fs/cgroup/memory.swap.max` must print `0`, and `docker info`
  must not warn "No swap limit support". If either fails, the kernel does not account for swap
  (older cgroup v1 hosts need `swapaccount=1` on the kernel command line): turn swap off on the
  host instead.
- **Root on the host can still read the minter's memory.** No process can prevent that, so treat
  the minter's host like any machine that holds credentials: few administrators, kept updated,
  nothing else untrusted running on it.

## Running the minter

How the minter is reached, watched and recorded. The configuration keys are in
[the configuration reference](reference/mintmark-config.md).

**Mount directories, not single files,** for anything that changes while the minter runs: the
repository with the signed policy and `.sops.yaml`, the configuration and the TLS pair. Most
tools replace a file with a new one (Git, editors, certificate renewers), and under a
single-file Docker mount the container keeps seeing the old file, so a reload never sees the
change. Section 7.4 of the product spec mounts the repository read-only at `/repo` and the
configuration directory at `/config`. The minter can read everything in that checkout, which
by design is ciphertext and public files: keep it clean, with no rendered `.env` or other
plaintext left in it.

### HTTPS: native TLS or a reverse proxy

Agents send their token with every request, so the minter must be reached over HTTPS. Two
choices, equally supported:

- **Native TLS:** the minter serves HTTPS itself. Put the certificate and key in the
  configuration directory and name them in `mintmark.yaml`:

  ```yaml
  tls:
    cert_file: /config/tls/server.crt     # the certificate, then any intermediates
    key_file: /config/tls/server.key      # mode 0600, owned by the minter's user (65532)
  ```

  It then serves HTTPS only, with Go's defaults (TLS 1.2 and later). It refuses to start with a
  key readable by group or others, a pair that does not match, or a certificate that is expired
  or not yet valid. A renewed pair is loaded without a restart:
  [Replacing the TLS certificate](#replacing-the-tls-certificate).
- **A reverse proxy** (Caddy, Traefik, nginx) holds the certificate and passes plain HTTP to the
  minter on a private network. List the proxy's own address in `trusted_proxies`, so the minter
  takes the client's address from `X-Forwarded-For`:

  ```yaml
  trusted_proxies: [172.18.0.5/32]        # the proxy's own address: never 0.0.0.0/0
  ```

  List the proxy's own address, not its network. Everything inside a listed range may choose the
  client address the minter records and limits by, and a whole Docker network includes its
  gateway (`172.18.0.1`), the address Docker uses for connections to a published port. Give the
  proxy a fixed address on a network of its own with the minter (Compose `ipv4_address`). A range
  wider than /8 (IPv4) or /16 (IPv6) is refused: any client could then claim any address and
  escape the per-address limit.

The minter always serves at `/`. To serve it under a prefix such as `/mintmark/`, have the proxy
strip it:

- Caddy: `handle_path /mintmark/* { reverse_proxy mintmark:8080 }`
- Traefik: a `stripprefix` middleware, `traefik.http.middlewares.mintmark-strip.stripprefix.prefixes=/mintmark`
- nginx: `location /mintmark/ { proxy_pass http://mintmark:8080/; }` (the trailing `/` strips it)

Agents then use `https://<host>/mintmark` as the minter's address. `/v1/openapi.json` holds no
server address, so it is right under any prefix.

### What the internet may reach

If agents reach the minter from the internet (a cloud agent, say), forward **only `/v1/*`**
publicly, for example in Caddy:

```text
mint.example.com {
    handle /v1/* {
        reverse_proxy mintmark:8080
    }
    respond 404
}
```

`/healthz` and `/readyz` stay on your own network: `/readyz` shows the loaded policy's hashes and
signers and the audit file's size, which tell an outsider when you change things.
`mintmark minter-status` and `mintmark rekey --server` read `/readyz`, so run them against the
minter's LAN or VPN address.

The minter accepts at most 256 open connections, shared by every client, and 32 requests in
progress. One client holding many idle keep-alive connections can make others wait, so where the
minter faces an untrusted network, have the reverse proxy limit connections per client too.

Native TLS suits a LAN or VPN, or a tunnel that forwards only `/v1/*`. Do not open the minter's
own port to the internet: `/readyz` would be public and nothing would limit connections per
client. To reach the minter from the internet, put a reverse proxy or tunnel in front.

### Behind a chain of proxies

A common chain from the internet is Cloudflare, then a tunnel (Cloudflare Tunnel or Pangolin),
then a reverse proxy on your own network, then the minter. Two rules make the minter see the real
client address, which its per-address limit and audit lines need:

1. **Only the hop that connects to the minter goes in `trusted_proxies`**: here the on-site
   reverse proxy's address. The minter takes the rightmost address in `X-Forwarded-For` that is
   not a trusted proxy, so listing the tunnel or Cloudflare's ranges is not needed and would trust
   far more than you mean to.
2. **Every hop must pass the real client address along.** Cloudflare sends it in
   `CF-Connecting-IP`; the tunnel reaches the reverse proxy from its own address. Have the
   reverse proxy put the client address in `X-Forwarded-For`, for example in Caddy, for a site
   reached only through the tunnel:

   ```text
   reverse_proxy mintmark:8080 {
       header_up X-Forwarded-For {http.request.header.CF-Connecting-IP}
   }
   ```

   Check your proxy's documentation for the exact setting.
3. **The tunnel's public entrance must accept connections only from Cloudflare.** Anyone who
   reaches it some other way can set `CF-Connecting-IP` to any address: they choose the address
   your audit lines record, and by sending wrong tokens with an agent's address they can lock
   that agent out. Cloudflare hides the entrance's address but does not stop anyone who finds it,
   and scanners find servers by their certificates.
   - **Cloudflare Tunnel** needs nothing: the tunnel dials out, so it has no public entrance.
   - **Pangolin** runs on a server with public ports 80 and 443. Firewall them to Cloudflare's
     published IP ranges (<https://www.cloudflare.com/ips/>, which change now and then, so
     update the rule), or use Cloudflare's Authenticated Origin Pulls, or have Pangolin's Traefik
     trust forwarded headers only from those ranges. Without one of these, the client address
     the minter sees is whatever the sender chose.

Keep that on-site reverse proxy even when the tunnel could reach the minter directly (a Pangolin
or Newt target, say): connecting straight to the minter, the tunnel would be the trusted hop and
`X-Forwarded-For` would hold Cloudflare's edge address, so every client would look like
Cloudflare. If `CF-Connecting-IP` is ever missing, the example above sends an empty
`X-Forwarded-For`, which the minter refuses with `400`: it fails closed.

If a hop drops the address, every request counts as the tunnel's address: one agent's failed
logins could then block every agent. A `mint` line whose `client` is always the same address
says this has happened.

### Monitoring

- **Docker and Komodo** show the container's health from the image's `HEALTHCHECK`, which runs
  `mintmark healthcheck`: healthy while the minter is ready. It ignores warnings, with one
  exception: with native TLS it also fails once the certificate has expired, since clients would
  refuse it, so the container turns unhealthy even though `/readyz` still answers `200`.
  With native TLS it also checks that the minter serves the certificate in `cert_file`. When a
  renewal writes files the minter refuses (`tls_reload_refused` or a refused `config_reload` in
  its log), the minter keeps serving the old certificate and agents notice nothing, but the
  container turns unhealthy until the files are fixed. That is on purpose: it is the alert that
  the renewal failed. Restarting does not help, because the minter would refuse to start on the
  broken files; fix them, and the next check clears it.
- **Gatus** (or any HTTP monitor) on the minter's LAN address: two endpoints on `/readyz`, one
  for readiness, one for warnings.

  ```yaml
  endpoints:
    - name: mintmark ready
      url: "https://<minter's LAN address>:8080/readyz"
      interval: 1m
      conditions:
        - "[STATUS] == 200"
    - name: mintmark warnings
      url: "https://<minter's LAN address>:8080/readyz"
      interval: 1m
      conditions:
        - "len([BODY].warnings) == 0"
  ```

  Use `http://` when a reverse proxy serves TLS and the minter itself speaks plain HTTP. With
  native TLS from your own certificate authority, give the monitor that CA.

`/readyz` answers `503` when a check fails, and the minter's log says why. A warning keeps it
`200`; each says what to do:

| Warning | Meaning | What to do |
|---|---|---|
| `tls_certificate_expiring` | the served certificate expires within 14 days (also logged daily); once it expires, the healthcheck fails | renew it: [Replacing the TLS certificate](#replacing-the-tls-certificate) |
| `audit_file_large` | `audit.jsonl` is over 100 MB | move it aside ([The audit record](#the-audit-record)) |
| `audit_write_failing` | the minter's last write to `audit.jsonl` failed; minting continues, unrecorded | fix the disk space or permissions the `audit_write_failed` log line names, then send a dry-run mint (`"dry_run": true`) to clear it at once; otherwise the next mint clears it |

### The audit record

Two files in the data directory, both JSON lines and never holding a value or a token:

- **`audit.jsonl`**: every request made with a valid token (each mint, refused ones too), every
  token and operator-key change, every reload and TLS change. Mintmark never rotates or trims it.
  To archive it, move it aside (`docker exec mintmark mv /data/audit.jsonl
  /data/audit-2026-12.jsonl`, then copy that out); the next event starts a new file.
- **`attempts.jsonl`**: refused attempts before a valid token (wrong or revoked tokens, the
  request cap, the address limit). A flood of guesses becomes one summary line per address per
  minute. It rotates by itself at 10 MiB, keeping five old files.

The same events are on the minter's log at any log level. Back up `audit.jsonl` with the rest of
`/data`. [The reference](reference/audit-log.md) has every event's fields.

## First setup

**When:** adopting Mintmark in a repository that keeps SOPS-encrypted secrets (product spec
section 8.1, steps 2 to 4, and pinning your key on each host).

**You need:** your operator key; an age identity that is (or will be) an operator recipient;
push access to the repository and the ability to merge a change that fails CI.

**Why the order matters:** nothing on the base branch can vouch for the first operator key, so
the first change of trust files fails CI by design (F59) and you merge it deliberately. After
that, CI checks everything against the keys the base branch holds.

1. **Write the trust files**, in a change of their own:

   ```bash
   mintmark trust add-operator --out .mintmark/operator_signers --name alice "$(cat ~/.ssh/mintmark-operator.pub)"
   ```

   Shows the key's type and fingerprint and asks. The entry is for the operator namespaces
   only, so it can never sign a receipt. Then write `.mintmark/policy.yaml` (see
   [docs/reference/policy-format.md](reference/policy-format.md)), starting with
   `repository: <owner>/<name>`, this repository's name (`mintmark sign` adds `serial` and
   `sops_config_sha256`). Copy the name exactly as GitHub shows it, upper and lower case
   included: it is compared exactly. After renaming or moving the repository, update
   `repository:` and sign the policy again. Then make `.sops.yaml`'s rules
   cover each host's whole directory (`^hosts/app-host-01/.*`), listing the host's key and every
   operator recipient.

2. **Check and sign the policy and `.sops.yaml`:**

   ```bash
   mintmark sign .mintmark/policy.yaml .sops.yaml
   ```

   Runs `policy check` first and signs nothing if it fails; on success writes
   `.mintmark/policy.yaml.sig` and `.sops.yaml.sig`. One touch per file with a security key.

3. **Commit and merge step 1 and 2 alone.** CI's `verify --base` fails with "trust file changed:
   needs operator review": review the diff yourself and merge it deliberately (override the
   required check if it is already required).

4. **Seal the existing hand-written files**, in a second change:

   ```bash
   mintmark seal --all
   ```

   Checks each SOPS file that has neither a receipt nor a seal as `verify` would (recipients,
   names, no plaintext value) and refuses all of them if any is wrong, then writes a
   `<file>.seal` beside each, signed by you. It decrypts nothing. Commit the seals: CI now checks
   them against the operator key on the base branch, and passes.

   Because `seal` decrypts nothing, it cannot see a value Docker Compose would change (see
   [Choosing a hand-written value](#choosing-a-hand-written-value)); `render` would then refuse
   that file at its first deploy. Check each dotenv file first. This prints only the names of
   the variables to change, never a value:

   ```bash
   sops decrypt --input-type dotenv --output-type dotenv hosts/app-host-01/.env.sops \
     | grep -E '\$|\\n|=["'\'']|=[[:space:]]|[[:space:]]$|[[:space:]]#' | cut -d= -f1
   ```

   No output means the file is fine. For each name printed, change the value with
   `mintmark edit` (which checks it again) before sealing. A value written as `$$` today, to
   mean one `$`, is printed too: give that secret a new value without `$`.

5. **Make `mintmark verify --base "refs/remotes/origin/<target branch>" --repository "$GITHUB_REPOSITORY"` a required check**
   (the base named in full: a short name must be a branch, and a tag is named in full), with a `CODEOWNERS` rule
   naming you for `.sops.yaml`, `.mintmark/` and the CI workflows (section 8, item 5).

6. **Pin your key on each deploy host**, by hand, from the key you hold, never from the
   repository:

   ```bash
   sudo mintmark trust add-operator --out /etc/mintmark/operator_signers --name alice "<public key line>"
   ```

   Check the fingerprint it shows against `ssh-keygen -lf ~/.ssh/mintmark-operator.pub`.

7. **Start the minter and trust your key on it.** Deploy the container as in section 7.4 of the
   product spec, with an empty `/data`. Its `healthcheck:` runs `mintmark healthcheck`, so
   Docker and Komodo show the container unhealthy until the minter is ready (warnings do not
   count). The test kit's `compose.yaml` is a working example. It starts, generates its signing key, and stays **not ready** until it trusts an operator key:

   ```bash
   docker exec mintmark mintmark operator-key add --name alice "<public key line>"
   docker kill --signal HUP mintmark   # load now rather than at the next check; the log says "ready"
   ```

   `docker logs mintmark` says why it is not ready, if it still is not (a missing signature, a
   policy check failure, a serial lower than the last it loaded).

8. **Record the minter's signing key** in the repository, so CI can check receipts:

   ```bash
   docker exec mintmark mintmark signing-key show
   ```

   prints its name, public key, fingerprint and the `allowed_signers` line. Note the fingerprint.
   Add the line to `.mintmark/allowed_signers` and merge it before any minted file (it is a
   trust file, so CI asks for your review, F59). Deploy hosts pin the same key with `mintmark
   trust add`, checking this fingerprint ([On the host itself](#on-the-host-itself)).

9. **Issue a token** for each requester: [Issuing a token](#issuing-a-token).

10. **Mint a test secret** with `mintmark mint`, first with `--dry-run`, then for real, on a
    branch of your repository, commit the files and watch CI's `verify --base` pass:

    ```bash
    MINTMARK_TOKEN=<token> mintmark mint --server https://mint.example.com --host app-host-01 \
      --service myapp --secret MYAPP_TEST_SECRET:base64 --rotation allowed --dry-run
    ```

11. **Back up the minter's data directory** (`/data`), and again after every token you issue or
   revoke. It holds the token store `tokens.json`, the trusted operator keys, the minter's
   signing key and the policy serial record. A lost or damaged `tokens.json` cannot be rebuilt:
   without a backup, every agent needs a new token
   ([Recovering an unreadable token store](#recovering-an-unreadable-token-store)). The backup
   holds the minter's **private signing key** (unless you supply it with `signing_key_file`):
   whoever can read it can sign receipts as the minter. Encrypt the backup and keep it as private
   as the minter itself; it can also bring revoked tokens back if restored carelessly.

**How to tell it worked:** `mintmark policy check --data-dir <minter data dir>` reports both
signatures valid; `mintmark verify` passes; the CI run of step 4 passes.

**If it fails halfway:** every step can be run again. `seal --all` leaves a seal that still
matches alone; `sign` replaces a signature. If `policy check` fails, fix the policy or
`.sops.yaml` as its messages say and run `sign` again.

## Adding a host

**When:** a new deploy host will receive secrets.

**You need:** the new host's age public key; your operator key.

1. Add a `.sops.yaml` rule for the host's whole directory, listing the host's key and every
   operator recipient:

   ```yaml
     - path_regex: '^hosts/app-host-03/.*'
       age: 'age1pq1<host key>,age1pq1<operator>,age1pq1<master>'
   ```

   and the host to the policy, under `hosts:` (`recipients: sops_config`, or an inline list).
   Write **one rule per host directory**, anchored like `^hosts/app-host-03/`, giving every
   file under it the host's keys. Mintmark encrypts all of a host's files to the same keys, so
   a rule that gives one service, or one file, different keys does not work with it: the
   minter refuses those requests (`403 host_not_permitted`, the rule named in its log) and
   `verify` refuses those files. An unanchored rule, such as `app-host-03/`, also matches inside
   other hosts' paths, with the same result; `policy check` warns about that shape, but cannot
   see a per-service rule in advance.

2. Check, sign and re-key in one step:

   ```bash
   mintmark rekey --dry-run      # shows policy check and what it would sign
   mintmark rekey
   ```

   `rekey` runs `policy check`, signs `.sops.yaml` and, since its content changed, the policy,
   then runs `verify`. A new host has no files yet, so nothing is re-keyed.

3. Commit `.sops.yaml`, the policy and both `.sig` files, alone.

**How CI reacts:** `verify --base` accepts the changed `.sops.yaml` and policy because a base
operator key signed them, and runs `policy check` on the policy.

**How the minter reacts:** it mints for the new host only after it loads the new `.sops.yaml` and
policy: [Updating the minter after a re-key](#updating-the-minter-after-a-re-key) after the merge
(F82, section 8 item 10). `rekey` reminds you, and with `--server` checks it for you.

**If it fails halfway:** run `mintmark rekey` again; it signs only what is unsigned or changed.

### On the host itself

Once the change above is merged, set the host up to deploy. You need on the host:

- **`mintmark`.** Until release binaries are published, build it from the source on any machine
  with Go, at one commit you have reviewed, and copy the same binary to every host
  (`GOARCH=arm64` for an ARM host). The `install-tools.sh` copied with it pins the matching `sops`:

  ```bash
  git clone https://github.com/StudlySpud/mintmark && cd mintmark
  git checkout <reviewed commit>
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o mintmark ./cmd/mintmark
  scp mintmark scripts/install-tools.sh app-host-03:
  ```

  Then, on the host: `sudo install -m 0755 ~/mintmark /usr/local/bin/mintmark`.
- **`sops` at the pinned version:** `sudo ~/install-tools.sh --sops-only` installs it into
  `/usr/local/bin`, checked against its pinned checksum (it needs `curl`). For Komodo, give
  `--prefix /opt/mintmark/bin` and install `mintmark` there too ([With Komodo](#deploying-with-render)).
- **`git`**, from the system's packages.
- **The host's age key** where `sops` finds it: `SOPS_AGE_KEY_FILE` set to its path in the
  environment `render` runs in.
- **The deploy user:** the user that runs `render` and Docker Compose on every deploy (the same
  one, since the `.env` is readable only by it). For Komodo it is the user Periphery runs as,
  root unless you changed it. The host's age key must be readable by it.

**The host's checkout** (here `/srv/infra`) is cloned and pulled by the deploy user, so it owns
it: Git refuses to read a checkout another user owns ("detected dubious ownership"), and `render`
shows that message. (Or add the folder to the deploy user's `safe.directory`.)

**Run every `render` and `ledger` command as the deploy user**, never with plain `sudo`: they
rewrite `/var/lib/mintmark/ledger.json`, and a ledger written by root (mode `0600`) stops every
later deploy with "permission denied". On a plain host, from the checkout:
`sudo -u deploy env SOPS_AGE_KEY_FILE=/etc/age/host.key mintmark <command> ...` (here and below,
`deploy` is the deploy user). With Komodo, run them inside the Periphery container in the stack's
folder: `docker exec -it -w /etc/komodo/stacks/<stack>/<run directory> <periphery container>
mintmark <command> ...`, with `--dir ..` as in its pre-deploy command.

1. **Pin the minter's key**, checking its fingerprint against `mintmark signing-key show` run on
   the minter's own host (by hand, never from the repository):

   ```bash
   sudo mkdir -p /etc/mintmark
   sudo mintmark trust add --server https://mint.example.com --out /etc/mintmark/allowed_signers \
     --fingerprint SHA256:<from signing-key show>
   ```

   It refuses a fingerprint that does not match; run without `--fingerprint` on a terminal to see
   it and answer `y`. A minter on a private CA needs `--ca-file` (or `MINTMARK_CA_FILE`); one on
   plain HTTP on a trusted LAN needs `--allow-http` (or `MINTMARK_ALLOW_HTTP=1`) and is warned of.
2. **Pin your operator key**, from the public key you hold:

   ```bash
   sudo mintmark trust add-operator --out /etc/mintmark/operator_signers "$(cat ~/.ssh/mintmark-operator.pub)"
   ```

3. **Start the ledger** with the first render, run once by hand with `--init-ledger`:

   ```bash
   sudo install -d -m 0700 -o deploy /var/lib/mintmark
   sudo install -d -o deploy /srv/myapp        # the app's folder, where its .env goes
   cd /srv/infra   # the host's checkout of the repository
   sudo -u deploy env SOPS_AGE_KEY_FILE=/etc/age/host.key \
     mintmark render --dir hosts/app-host-03 --service myapp --out /srv/myapp/.env --init-ledger
   ```

   The ledger's folder belongs to the deploy user, mode `0700`: every deploy takes its lock and
   writes the ledger there. With Komodo, do it as in [With Komodo](#deploying-with-render) instead.

   Never put `--init-ledger` in the deploy command: a ledger that goes missing later must stop the
   deploy, not start again silently.
4. **Back up `/var/lib/mintmark`** with the host's other state. If it is lost, rebuild it as in
   [Rebuilding a host](#rebuilding-a-host): nothing is lost but the host's memory of what it
   deployed, which is what stops a forbidden secret changing or an old value coming back.

**How to tell it worked:** the render prints each secret as `new`, writes the `.env` with mode
`0600`, and `mintmark ledger show` lists them.

## Deploying with render

**When:** every deploy on a host: `mintmark render` is the step that turns the repository's secret
files into the `.env` Docker Compose reads.

```bash
mintmark render --dir hosts/app-host-01 --service myapp --out /srv/myapp/.env
docker compose --project-directory /srv/myapp up -d
```

`render` verifies every secret file under `--dir` against the keys pinned in `/etc/mintmark/`
(never files from the repository), checks each against the host ledger in `/var/lib/mintmark/`,
decrypts with `sops` and writes one `.env`, mode `0600`. With `--service`, only that service's
minted files go in; add a hand-written file with `--include hosts/app-host-01/.env.sops`. If
anything is wrong it writes nothing, exits non-zero, and the running containers keep their old
configuration: see [A deploy was refused](#a-deploy-was-refused).

- **One folder per app.** Give each app its own `--out`, so each `.env` holds only that app's
  secrets.
- **Run `render` as the same user as Compose.** The `.env` belongs to whoever runs `render`, with
  mode `0600`, so Compose must run as that user to read it.
- **Name each secret in the compose file.** The `.env` (or Komodo's `--env-file`) only fills
  `${NAME}` in the compose file; nothing reaches a container unless the file names it. Pass each
  as `NAME: ${NAME}` under the service's `environment:`, or give the service `env_file:` with the
  rendered file.
- **Keep `--out` outside the checkout**, or ignored by Git: add its name, and `*.mintmark-tmp-*`
  for the temporary file `render` writes beside it, to the repository's `.gitignore`. `render`
  refuses an `--out`, or a temporary file beside it, that Git would commit, and names the line to
  add.

**With Komodo:** `render` runs as each stack's pre-deploy command, inside the Periphery container,
so everything it needs goes into that container. One stack per app, its compose file in the app's
own folder below the host's folder (for example `hosts/app-host-01/myapp/compose.yaml`, run
directory `hosts/app-host-01/myapp`).

1. **On the host,** as root: put `mintmark` and `sops` in `/opt/mintmark/bin` (above, with
   `--prefix /opt/mintmark/bin`), pin the keys into `/etc/mintmark` (steps 1 and 2 of
   [On the host itself](#on-the-host-itself), running `/opt/mintmark/bin/mintmark`), and make
   the ledger's folder with `sudo install -d -m 0700 /var/lib/mintmark` (Periphery runs as root;
   use `-o` with its user if you changed that).
2. **In the Periphery container's compose entry,** add:

   ```yaml
   volumes:
     - /opt/mintmark/bin:/opt/mintmark/bin:ro        # mintmark and sops
     - /etc/mintmark:/etc/mintmark:ro                # the pinned minter and operator keys
     - /var/lib/mintmark:/var/lib/mintmark           # the ledger, which must persist
     - /etc/age/host.key:/etc/age/host.key:ro        # the host's age key
   environment:
     PATH: /opt/mintmark/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
     SOPS_AGE_KEY_FILE: /etc/age/host.key
   ```

   `PATH` matters: `render` runs `sops` and `git` by name. Periphery's image has `git` already
   (check with `docker exec <periphery container> git --version`). Redeploy Periphery.
3. **In the repository,** add to `.gitignore`: `mintmark.env` and `*.mintmark-tmp-*`.
4. **In each stack's configuration:**
   - pre-deploy command, run in the run directory:
     `mintmark render --dir .. --service myapp --out mintmark.env` (`--dir` is the host's folder;
     `--service` keeps other apps' secrets out; add `--include ../.env.sops` only if this app needs
     the host's hand-written secrets);
   - additional env file `mintmark.env`, **with tracking turned off**. A tracked env file is read
     and stored by Komodo and shown in its UI, which would put every decrypted value there (and a
     tracked file must exist before the pre-deploy command runs). In a resource sync's TOML that is
     `additional_env_files = [{ path = "mintmark.env", track = false }]`; the plain string form
     means tracked. Komodo passes it to Compose with `--env-file`, and keeps its own `.env` for the
     stack's Environment, so do not write to `.env`;
   - **no minted name in the stack's Environment:** Komodo passes its own `.env` last, and it wins;
   - config files to track: `../secrets/mintmark.index` (and `../.env.sops` if included), so a
     newly minted or rotated secret redeploys the stack.
5. **Start the ledger:** deploy the stack once. Its pre-deploy step fails saying the host has no
   ledger, which is expected (nothing is started). Komodo has now cloned the repository, so run
   the first render once by hand in that folder (inside the container, by default
   `/etc/komodo/stacks/<stack name>/<run directory>`):

   ```bash
   docker exec -w /etc/komodo/stacks/myapp/hosts/app-host-01/myapp <periphery container> \
     mintmark render --dir .. --service myapp --out mintmark.env --init-ledger
   ```

   Then deploy again. A non-zero exit from render stops every later deploy, leaving the running
   containers as they were: see [A deploy was refused](#a-deploy-was-refused).

**With a plain shell script or cron job:** `git pull --ff-only`, then the two commands above, and
stop on the first failure (`set -e`).

## A deploy was refused

**When:** `render` exited 1 and the deploy stopped. The running containers keep their old
configuration, so nothing is broken yet; take your time.

1. **Read what it says.** It names the file and why. The ledger refusals are:
   - a `rotation: forbidden` secret has new content;
   - a secret's new receipt is older than the one deployed (a rollback, or a value replayed from
     history);
   - a forbidden secret was turned `rotation: allowed`;
   - a hand-written file took the name of a forbidden secret the host holds;
   - a forbidden secret this host held was deleted without a deletion approval, and its name is
     back.

   Anything else (a signature, a recipient, a missing key) is a problem with the files or the
   host's setup, not with the ledger: fix that and deploy again. A hand-written value Docker
   Compose would change (`compose-value`) is fixed with `mintmark edit` on your workstation
   ([Editing a hand-written secret](#editing-a-hand-written-secret)).
2. **Decide whether the change is wanted.** If it is not, revert it in the repository and deploy
   again: nothing else is needed.
3. **If it is wanted, use a way the refusal lists** ("If this is deliberate: ..."). There are two,
   and the refusal names only those that work for that case. Both are deliberate and leave a record.
   - **The usual way, in the repository:** approve exactly that change with `mintmark accept` on
     your workstation ([Approving a forbidden rotation](#approving-a-forbidden-rotation)), merge
     it, and deploy again. Every host then accepts it.
   - **The break glass, on this host only**, when the repository cannot wait:

     ```bash
     cd /srv/infra
     sudo -u deploy env SOPS_AGE_KEY_FILE=/etc/age/host.key \
       mintmark ledger accept --dir hosts/app-host-01 --service myapp MYAPP_DATA_KEY
     ```

     With Komodo, in the stack's folder inside the Periphery container (`-it`: it asks):

     ```bash
     docker exec -it -w /etc/komodo/stacks/myapp/hosts/app-host-01/myapp <periphery container> \
       mintmark ledger accept --dir .. --service myapp MYAPP_DATA_KEY
     ```

     Run it as the deploy user, as above, never with plain `sudo` ([why](#on-the-host-itself)).
     Give it the same `--dir`, `--service` and `--include` as the refused render. It verifies the
     repository with the pinned keys, shows the secret, what the ledger holds and what would
     replace it, and asks. It holds the ledger's lock while it asks, so answer the prompt, then
     deploy: a deploy started meanwhile waits up to 60 seconds, then fails safely. The next render
     passes that exact content once and records it as accepted by hand; `mintmark ledger show`
     lists it. Then approve it in the repository too when there is time, so the other hosts
     accept it.

Re-minting a forbidden secret under a **new name** is a new secret, not a rotation: nothing is
refused, and the app's configuration change to the new name shows in review.

**If it fails halfway:** `ledger accept` changes nothing until you answer yes, and nothing after
that but one pending acceptance. `mintmark ledger show` lists what is pending.

## Rebuilding a host

**When:** a host gets a new age key: rebuilt, reinstalled, or its key replaced.

**You need:** the host's new age public key; an age identity that can decrypt the host's files
(an operator recipient); your operator key.

1. Replace the host's old key with the new one in its `.sops.yaml` rule (or in the policy, for an
   inline host such as `lab-host`).
2. Run `mintmark rekey`. It shows per host the recipients added and removed, signs `.sops.yaml`
   (and the policy, if you changed it), runs `sops updatekeys` on exactly the files whose
   recipients differ, re-seals sealed files that are not dotenv, and runs `verify`. Receipts and
   dotenv seals do not change: their hash leaves out the recipient lines (F65).
3. Commit everything it changed, alone.

**How CI reacts:** the files are listed as `re-keyed`; it fails a file whose recipients still do
not match the new rules, with a hint to run `mintmark rekey`.

**How the hosts react:** the rebuilt host can decrypt with its new key once the change is
deployed. The removed key can still decrypt the copies in Git history: if it was removed because
it leaked, rotate the secrets it could read (F67).

**On the host:** a rebuilt host has no ledger. Set it up again as in
[On the host itself](#on-the-host-itself) (or [With Komodo](#deploying-with-render)): pin the keys,
make `/var/lib/mintmark` owned by the deploy user, and run the first render as the deploy user
with `--init-ledger`. If you restored
`/var/lib/mintmark` from a backup, render without `--init-ledger`: secrets rotated since the backup show as
rotated, and a forbidden one that changed is refused as usual.

**If it fails halfway:** run `mintmark rekey` again. For a sealed YAML, JSON or INI file
interrupted between re-keying and re-sealing, `rekey` kept a copy of its old ciphertext in
`~/.local/state/mintmark/pending/` and re-seals it only if nothing but the recipients changed;
otherwise it stops, names the file, and asks you to check it and run `mintmark seal` on it.

## Updating the minter after a re-key

**When:** after any change to `.sops.yaml` or the policy is merged (a host added, rebuilt or
retired, an operator recipient changed), or when `mintmark rekey --server` or
`mintmark minter-status` says the minter is out of date.

**Why:** the minter encrypts to the recipients of the `.sops.yaml` and policy it has loaded. Until
it loads the new ones it keeps encrypting to the old recipients, and CI then refuses what it mints
(F82).

**You need:** the minter's LAN or VPN address (its health endpoints are not on the public route);
the merged repository checked out on your machine.

1. Deploy the merged policy, `.sops.yaml` and their `.sig` files to the directories the minter
   reads them from (for a container, the directories mounted at `/config` and `/repo`).
2. The minter checks its files every 30 seconds. To load them now, send it `SIGHUP`:
   `docker kill --signal HUP mintmark`, or `kill -HUP <pid>` for a local process.
3. In the repository, run `mintmark minter-status --server https://<minter's address>`. Each file
   should say `up to date` and the command should exit `0`. `mintmark rekey --server <address>`
   runs the same check at the end of a re-key.

**Reaching the minter on your network:** the check sends no token and reads only public hashes.
If the minter's certificate comes from your own certificate authority (native TLS on the LAN),
your machine does not trust it by default and the check fails with "certificate signed by unknown
authority". Add the CA to your system's trusted certificates (Keychain Access on a Mac, the
certificate manager on Windows, `update-ca-certificates` on Debian and Ubuntu), or on Linux name
it for one run: `SSL_CERT_FILE=ca.crt mintmark minter-status --server https://...`. On a
trusted LAN or VPN with no TLS at all, `--allow-http` is acceptable: it warns on every call,
because a forged answer could then say "up to date" when it is not.

The same two settings work for every command that talks to the minter (`mint`, `trust add`,
`minter-status` and `rekey --server`): `--ca-file <file>` or `MINTMARK_CA_FILE` for a private CA,
and `--allow-http` or `MINTMARK_ALLOW_HTTP=1` for plain HTTP to another machine (always warned of;
`http://` to this machine needs neither). `mint` and `trust add` go through `HTTPS_PROXY` and
`NO_PROXY`; the status commands, meant for the minter's own network, do not.

**If it is still out of date:** the minter's log says why it refused the files (`policy_rejected`,
with the reason). The usual causes are files not deployed where the minter reads them, a signature
by an operator key the minter does not trust (`mintmark operator-key list`), or a policy serial
lower than the one it last loaded. Until it loads valid files, the minter keeps the ones it had.

## Reloading configuration and trust files

**When:** you changed `mintmark.yaml` (log level, limits, trusted proxies, TLS file paths), the
signed policy or `.sops.yaml`, or `operator_signers`, and want the running minter to use them.

The minter checks its files every 30 seconds by content, and at once on `SIGHUP`. No restart is
needed, and a request in progress finishes with what it started with.

1. Put the changed files where the minter reads them (for trust files, merge and deploy the
   repository; see [Updating the minter after a re-key](#updating-the-minter-after-a-re-key)).
2. Wait 30 seconds, or `docker kill --signal HUP mintmark` (`kill -HUP <pid>` for a local
   process).
3. Read the result in `docker logs mintmark`:
   - `config_reload` with `outcome: applied`: in use. For trust files it names the new serial,
     hashes and signers.
   - `config_reload` with `outcome: refused` and a `reason`: the new `mintmark.yaml` is invalid;
     the old one stays in use. Fix it and the next check tries again.
   - `config_reload` with `outcome: needs_restart`: you changed `name`, `repository`, `listen`,
     `signing_key_file` or turned `tls` on or off. Nothing changed; restart the container
     (`docker restart mintmark`) to apply it.
   - `policy_rejected` with `reasons`: the new policy or `.sops.yaml` failed its checks; the
     policy in force stays (`kept_serial`). One exception: if a key that signed the policy in
     force is no longer trusted, the minter drops it and is not ready until a policy signed by a
     trusted key loads.

A check that lands in the middle of a `git pull` (the policy updated, its `.sig` not yet) gives
one harmless `policy_rejected`; the next check, once both are in place, loads them.

**How to tell it worked:** `mintmark minter-status` says up to date (for trust files), or
`/readyz` shows what you expect.

## Replacing the TLS certificate

**When:** the certificate is renewed (by certbot, acme.sh or by hand), or `/readyz` warns
`tls_certificate_expiring`. Only with native TLS; behind a reverse proxy, the proxy renews.

**You need:** the new certificate (with any intermediates) and its key.

1. Write both files over the old ones, in the directory the minter reads them from. The key must
   be mode 0600 and owned by the minter's user: the image runs as user 65532, not root, so it
   cannot read root's files. certbot writes root-owned files under `/etc/letsencrypt`, so copy
   them with a deploy hook, for example `/etc/letsencrypt/renewal-hooks/deploy/mintmark.sh`:

   ```sh
   #!/bin/sh
   set -e
   dir=/srv/mintmark/config/tls
   install -o 65532 -g 65532 -m 0644 "$RENEWED_LINEAGE/fullchain.pem" "$dir/server.crt.new"
   install -o 65532 -g 65532 -m 0600 "$RENEWED_LINEAGE/privkey.pem" "$dir/server.key.new"
   mv "$dir/server.crt.new" "$dir/server.crt"
   mv "$dir/server.key.new" "$dir/server.key"
   ```

2. The minter loads the new pair at its next check (within 30 seconds), or at once on
   `docker kill --signal HUP mintmark`. New connections get the new certificate; open ones keep
   the old until they close.

**How to tell it worked:** the log says `tls_reloaded` with the new `sha256` and `not_after`, and
`/readyz`'s `tls` shows them.

**If it is refused:** `tls_reload_refused` names the reason (the pair does not match, the
certificate is expired or not yet valid, the key is readable by group or others) and the minter
keeps serving the old pair. Docker and Komodo show the container unhealthy meanwhile, because
the healthcheck finds the minter serving a certificate other than the one in the file: that is
the alert, not a fault. Do not restart it (it would refuse to start on the broken files). Fix the
files; the next check loads them and the container turns healthy again.

**If you changed the paths:** pointing `tls.cert_file` and `tls.key_file` in `mintmark.yaml` at
new files is checked as a whole. If the new pair does not load, the minter logs `config_reload`
`refused` with the reason, keeps both the old configuration and the old pair, and tries again at
each check until the files or the paths are fixed. A tool that rewrites the
certificate and then the key in place can cause one harmless `tls_reload_refused` ("does not
match") between the two writes, followed by `tls_reloaded` at the next check; writing new files
and renaming them, as above, avoids it.

## Editing a hand-written secret

**When:** changing a value a person sets by hand (an SMTP password, a vendor token), or
creating such a file.

**You need:** a terminal; an age identity that can decrypt the file; your operator key.

```bash
mintmark edit hosts/app-host-01/.env.sops
```

It runs `sops edit` on your terminal (only `sops` shows you the plaintext), then checks the file
as `seal` would and seals it again. For a dotenv file it also has `sops` decrypt it once, in
memory, to check that Docker Compose will pass each value on unchanged, and refuses to seal a
value that holds a `$`, a `\n`, a quote at its start, a space or tab at either end, or a
space or tab before `#`. The message names the variable and the reason, never the value: change
the password, or pick one without those characters (see
[Choosing a hand-written value](#choosing-a-hand-written-value)). Closing the editor without changes
changes nothing. A new path is created with the recipients `.sops.yaml` gives it. Minted files
are refused.

Commit the file and its `.seal`. **CI** lists the file as `changed`. **How to tell it worked:**
`mintmark verify` passes.

**If it fails halfway:** if the edit was saved but sealing was refused (a duplicate variable name,
a plaintext value, a value Docker Compose would change), fix the file with `mintmark edit` again; `verify` fails until it is sealed.

### Choosing a hand-written value

Docker Compose reads the `.env` that `render` writes and changes some values on the way to the
app: it reads `$` as the start of another variable's name (and `$$` as one `$`), removes a quote
at the start of a value and spaces at either end, and ends the value at a space followed by `#`.
The app would then get a different password from the one you typed, with no error. So `edit`
refuses to seal such a value, and `render` refuses to deploy one. Two more are refused to be
safe, though Compose leaves them alone: a tab before `#`, and `\n` typed as a backslash then
`n`, which `sops` stores as a line break.

| Accepted anywhere in the value | Refused |
|---|---|
| Letters, digits | `$`, anywhere |
| `- _ . , : ; ! ? @ % ^ & * + = ~ / \ \| < > ( ) [ ] { } ` and backticks | `\n` (a backslash then `n`), or a line break |
| `'` and `"` after the first character | `'` or `"` as the first character |
| `#`, unless a space or tab comes just before it | A space or tab before `#` |
| Spaces and tabs between other characters | A space or tab at the start or end |

**Passwords from a password manager.** Most generators cannot leave out one symbol, so the
simplest safe setting is **letters and digits only, 32 characters long**. That is about 190 bits,
far more than any attacker can guess, and longer than a 20-character password with symbols. If
a service insists on a symbol, keep symbols on and generate again whenever the result contains a
`$`, starts with a quote, or contains a space. A passphrase (several random words) is fine,
with spaces or `-` between the words, as long as no word starts with `#`.

**A value you cannot choose** (a vendor's API key that contains `$`): ask the vendor for a new
one. There is no escape that both Compose and the app read the same way.

## Adding or retiring an operator key

**When:** adding a second key (recommended: a spare security key, or an offline key file in your
password manager), or retiring a healthy key you no longer use.

**Adding a key**, in all three places:

```bash
docker exec mintmark mintmark operator-key add --name alice "<public key line>"        # the minter
sudo mintmark trust add-operator --out /etc/mintmark/operator_signers --name alice "<public key line>"   # each host
mintmark trust add-operator --out .mintmark/operator_signers --name alice "<public key line>"            # the repository
```

Each prints the key's fingerprint: compare it with `ssh-keygen -lf <public key file>`. The
host and repository commands also ask before writing; the minter's adds at once. Adding a key
that is already there changes nothing. Commit
`.mintmark/operator_signers` alone: CI fails it as a trust-file change by design, and you merge
it deliberately after review.

**Retiring a healthy key** keeps what it signed valid but refuses anything new. Re-sign the
policy and `.sops.yaml` with another key first (they carry no signed time), then add
`valid-before` to the old key's line in each host's file and the repository's:

```text
alice valid-before="20270101Z",namespaces="mintmark-policy/v1,mintmark-sops/v1,mintmark-seal/v1,mintmark-accept/v1,mintmark-delete/v1,mintmark-seal-minted/v1" ssh-ed25519 AAAA...
```

A seal is judged at its signed `sealed_at` and an approval at its `accepted_at`, so those made
before that date stay valid; the policy and `.sops.yaml` are judged at the current time. On the minter, remove the key:
`docker exec mintmark mintmark operator-key remove <fingerprint>`. If the key signed the policy
the minter serves, the command warns that the minter will stop minting within 30 seconds: re-sign
and deploy the policy with another key first. It looks for the policy at `/config/policy.yaml`
and `/repo/.mintmark/policy.yaml`; name another with `--policy`.

**How to tell it worked:** `mintmark policy check --data-dir <data dir>` and `mintmark verify`
pass; `mintmark verify --signed-by <old fingerprint>` lists only seals and approvals made before
the date.

## Replacing an operator key

**When:** moving from one operator key to another, for example to a new security key.

**The order matters:** add the new key everywhere, re-sign everything, check, and only then
remove the old key. Removing it first makes the minter drop its policy within 30 seconds (it
mints nothing until a policy signed by a trusted key arrives) and every hand-written file fail on
the hosts.

1. **Add the new key** in all three places, as in
   [Adding or retiring an operator key](#adding-or-retiring-an-operator-key). Merge the
   repository change deliberately.
2. **Re-sign everything with the new key**, in a change of its own:

   ```bash
   mintmark sign --key ~/.ssh/new-operator .mintmark/policy.yaml .sops.yaml
   mintmark sign --key ~/.ssh/new-operator --all-seals --all-approvals
   ```

   `--all-seals` keeps each seal's `content_sha256`, `names` and `sealed_at`, and changes only
   the signature and `sealed_by` (to the new key's name). `--all-approvals` does the same for
   approvals: every field is kept, `accepted_at` included, except `accepted_by` and the
   signature. Both refuse to re-sign anything whose current signature is not valid, since that
   would vouch for something no trusted key made. CI passes this change: the new key is on the
   base branch.
3. **Check** that the old key signs nothing any more:

   ```bash
   mintmark verify --signed-by <old key's fingerprint>
   mintmark policy check --data-dir <minter data dir>
   ```

   The list should be empty. If it is not, sign what it still shows before step 4.

4. **Remove the old key** from the minter (`docker exec mintmark mintmark operator-key remove <fingerprint>`), each host's
   pinned file and `.mintmark/operator_signers` (delete its line). Merge the repository change
   deliberately.

**If it fails halfway:** every step can be run again; until step 4 both keys are trusted, so
nothing is ever left without a valid signature.

## Revoking a compromised operator key

**When:** an operator key may be stolen.

Follow [Replacing an operator key](#replacing-an-operator-key) at once, with one difference:
re-sign everything the key signed, then **remove** it everywhere rather than giving it a
`valid-before` date, because a stolen key could sign a seal with any `sealed_at`. Removing it
from the minter takes effect within 30 seconds, or at once with `docker kill -s HUP mintmark`:
if the policy in force was signed by that key, the minter drops it and refuses every mint
(`503 not_ready`, logged as `not_ready` naming the key) until the policy you re-signed reaches
it. No restart is needed. Before
re-signing, check each seal's file is what you expect: `mintmark verify --signed-by
<fingerprint>` lists everything the key signed. A seal you cannot vouch for is better removed
and the file sealed again after you have checked its content with `mintmark edit`. Check each
approval the same way: re-signing it vouches for the change it approves, so confirm from the
repository's history that you made that change. An approval you cannot vouch for is better
deleted; the change it approved then needs a fresh `mintmark accept` if it has not yet reached
every host.

### When a policy's serial was set far too high

Each signed policy must have a greater `serial` than the last, in CI and at every minter (F86).
A policy signed with a huge `serial`, by a stolen key or by a typo before signing, would make
every later policy need a greater one, up to the largest allowed, 9007199254740991. To start the
count again:

1. **In the repository**, CI compares the policy with the base branch's. Remove
   `.mintmark/policy.yaml` and its `.sig` in a change of their own. CI fails it, because a trust
   file is deleted: review it and merge it deliberately. Where a branch rule lets no one merge a
   failing change, a repository administrator lifts that rule for this one merge and restores it
   straight after.
2. **Add the policy back** in the next change, signed with a key that is still trusted, with
   `serial: 1` or any number (remove the `serial` line and `mintmark sign` sets 1). With no policy
   in the base, CI treats it as first setup and accepts any `serial`.
3. **On each minter**, remove `policy-state.json` from its data directory, the record of the
   greatest `serial` it has loaded, for example `docker exec <container> rm /data/policy-state.json`.
   Within 30 seconds (or at once with `docker kill --signal HUP <container>`) the minter loads
   the policy again with no record, since it keeps retrying a policy it refused. It logs
   `policy_serial_first` with the policy's `serial` and hash. Check both against the repository
   (`sha256sum .mintmark/policy.yaml`) before you rely on it.

Never remove the record to get past a refusal you do not understand: a refused lower `serial`
is the minter telling you an older policy was deployed.

## Adding or replacing the master key

**When:** adding an offline master age key as an operator recipient, or replacing one.

The master key is an age recipient, not a signing key: it lets you decrypt and re-key any file
if your everyday age identity is lost (F68).

1. Make it offline: `age-keygen -o master.age` (post-quantum by default from age 1.4.0), and keep
   the identity file somewhere safe and offline. Only its public key goes in the repository.
2. Add (or replace) it under the policy's `operator_recipients`, in every `.sops.yaml` rule, and
   in every inline host's recipients in the policy.
3. Run `mintmark rekey`: it signs both files and re-keys every file of every host.
4. Commit the result alone.

**How to tell it worked:** `SOPS_AGE_KEY_FILE=master.age sops decrypt --input-type dotenv
--output-type dotenv <file> > /dev/null && echo decrypts` prints `decrypts` (without showing the
values), and `mintmark verify --base refs/heads/main --repository <owner>/<name>` lists every file as
`re-keyed`.

## Issuing a token

**When:** an agent or a person needs to mint secrets for one or more hosts (product spec 4.4).

**You need:** shell access to the minter's container or host, and a validly signed policy there
that names every host the token is for.

1. **Create it**, on the minter:

   ```bash
   docker exec -it mintmark mintmark token create --name agent-cloud --hosts app-host-01,app-host-02
   ```

   `--name` is lower-case letters, digits and dashes, and says who the token is for. One token
   holds a name at a time: to replace a token, rotate it ([Rotating a token](#rotating-a-token)).
   Each token also gets an id (`tok_7Q2mX4pLr9WcK3vN8sYd1B`), never reused, which receipts and logs record with
   the name. Each host must be in the signed policy the minter loads; if one is not,
   sign the policy change first. The token lasts 365 days unless you give `--expires 30d` (1h to
   3650d) or `--no-expiry`. The flags `--config`, `--sops-config` and `--data-dir`
   default as for `mintmark serve`; without `--policy` it reads the first of
   `/config/policy.yaml` and `/repo/.mintmark/policy.yaml` that exists.

2. **Store the token at once** where the agent reads it. It is printed once and only its hash is
   kept. Without a terminal (`docker exec` without `-t`, or in a script), standard output gets the
   token alone and everything else goes to standard error, so
   `TOKEN=$(docker exec mintmark mintmark token create ...)` captures just the token.

**How to tell it worked:** `mintmark token list` shows the token `active`, and a mint with it is
not refused as unauthorised. After the agent's first use, `last used` shows a time (written
within a minute, and when the minter stops).

Run the command as the minter's own user (`docker exec` without `-u`): files written as another
user cannot be read by the minter, and `token create` refuses to run that way.

**Setting up the agent:** give it the token as `MINTMARK_TOKEN` (or a file for `--token-file`)
and the minter's URL as `MINTMARK_URL`; it then runs `mintmark mint`. Set these, and
`MINTMARK_CA_FILE`, `HTTPS_PROXY` and `NO_PROXY` if used, in the platform's own setup (its
environment settings or secrets), not anywhere the agent can change them: they decide which
server the agent trusts with its token.

**If it fails:** "is not in the signed policy" means the host must be added to the policy, signed
and deployed first ([Adding a host](#adding-a-host)). "no validly signed policy" gives the
minter's own reason, the same one its `not_ready` log line names.

## Rotating a token

**When:** a token is due to expire, may have been seen by someone it should not have, or you
replace tokens on a schedule.

1. **Rotate it** on the minter, by name:

   ```bash
   docker exec -it mintmark mintmark token rotate agent-cloud
   ```

   In one step this issues a new token with the same name and hosts, and revokes the old one. The
   new token is printed once, as by `create`, with `replaces: tok_…, now revoked`. Each host must
   still be in the signed policy; if one is not, create a token for the hosts you need and
   revoke the old one. `--expires` and `--no-expiry` work as for `create`.

2. **Put the new token where the agent reads it.** The old token is refused from the minter's
   next request, so do this straight away; an agent mid-task gets a `401` until it has the new one.

**How to tell it worked:** `docker exec mintmark mintmark token list` shows the old id `revoked`
and the new id `active`, under the same name. Receipts minted with each record the name and
their own id (`requester_id`), so you can always tell which token asked.

## Revoking a token

**When:** a token is no longer needed, may have leaked, or every token must stop at once.

Run these as the minter's own user, with `docker exec` and no `-u`: files written as another user
(root, say) cannot be read by the minter, and the commands refuse to run that way.

1. **Find it:**

   ```bash
   docker exec mintmark mintmark token list
   ```

   Shows each token's id, name, hosts and status. It never shows a token or its hash.

2. **Revoke one:**

   ```bash
   docker exec mintmark mintmark token revoke tok_7Q2mX4pLr9WcK3vN8sYd1B
   ```

   A running minter refuses it from its very next request; there is no restart and no grace
   period. A mint already past its token check when you revoke finishes (within 25 seconds) and
   is in `audit.jsonl`; its files still have to be merged and deployed like any other.

3. **Emergency stop**, every active token at once:

   ```bash
   docker exec -it mintmark mintmark token revoke --all
   ```

   Lists every active token, asks `revoke all N tokens? [y/N]`, and revokes them all. Without a
   terminal (no `-it`, or in a script) it refuses to guess: add `--yes` instead,
   `docker exec mintmark mintmark token revoke --all --yes`. Then issue new tokens one by one, with
   new names, as you check each agent.

**How to tell it worked:** `token list` shows `revoked`; a mint with the token gets the same `401`
as any wrong token, and the minter's log names the token's id with the reason `token revoked`.

A revoked token stays in the list for ever, with its id, so its history stays readable. Its name
is free again: issue a new token under it when you need one.

## Replacing the minter's signing key

**When:** the minter's signing key is lost (its data directory was lost without a backup), you
want a new one on schedule, or it may have been copied (F34). The key is replaceable, not
precious: losing it costs a re-pin, never a secret. **A copied key is different**: follow the
steps below, but at step 3 remove its line rather than date it, and re-mint (see step 3).

**You need:** your operator key, to merge the trust-file change.

1. **Give the minter a new key.** Stop it, move the old key aside, and start it: it generates a
   new one and logs `signing_key_generated` with the new public key and fingerprint.

   `<data volume>` and `<image>` are the minter's data volume and image; this prints both:

   ```bash
   docker inspect mintmark --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}} {{.Config.Image}}'
   ```

   ```bash
   docker stop mintmark
   docker run --rm -v <data volume>:/data --entrypoint /bin/mv <image> /data/signing_key /data/signing_key.old
   docker run --rm -v <data volume>:/data --entrypoint /bin/mv <image> /data/signing_key.pub /data/signing_key.pub.old
   docker start mintmark
   docker exec mintmark mintmark signing-key show
   ```

   With `signing_key_file` in `mintmark.yaml`, the minter does not generate a key: stop it,
   move that file and its `.pub` aside, make a new pair in their place as the user the minter
   runs as (it refuses a key that user cannot read, or that others can), and start it again:

   ```bash
   ssh-keygen -q -t ed25519 -N "" -C mint-01 -f <signing_key_file>
   ```

2. **Add the new line to `.mintmark/allowed_signers`**, keeping the old one for now, and merge
   it (a trust-file change, so CI asks for your review). Both lines carry the same name: the new
   line is the one `signing-key show` printed, and the old one holds the key in
   `signing_key.pub.old` (or the `.pub` you moved aside). Files minted with the old key keep
   verifying as long as its line stays.
3. **Retire or remove the old key.**
   - **Lost, or replaced on schedule:** give the old line `valid-before` set to the UTC time
     you replaced it, ending in `Z`:

     ```text
     mint-01 namespaces="mintmark/v1",valid-before="20261214103000Z" ssh-ed25519 AAAA...
     ```

     Each receipt's signed `minted_at` is compared with it: receipts the old key signed before
     then keep verifying, and any it signs after are refused. A whole day such as `20261214Z`
     means midnight at the start of that day, so it also refuses receipts the old key signed
     earlier that day.
   - **May have been copied:** a `valid-before` date does **not** protect you. Whoever has a
     copy can sign a receipt with any `minted_at`, before your cutoff, for a file holding a
     value they chose. Remove the old line instead, in **two changes, merged in this order**
     (CI takes a trust-file change only as a change of its own):

     **Change A, while the old line is still on `main`:** replace every file the old key
     minted, so nothing depends on it.
     - Each `rotation: allowed` one: mint it again with the same request, service and names,
       adding `--replace` (`mintmark mint ... --replace`). The new key signs the new receipts.
     - Each `rotation: forbidden` one cannot be re-minted without losing its data: vouch for it
       with your operator key instead:

     ```bash
     mintmark seal --minted --since 2026-12-14 hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops
     ```

     `--since` is when the key may have been copied: a date, meaning the start of that day in
     your local time zone, or a time with a zone such as `2026-12-14T09:00:00+13:00`. It cannot
     be in the future. If you are unsure, give an earlier date: that refuses more, never less.

     The command reads everything it trusts from your local branch `main` (by default
     `refs/heads/main`, its full name, which no tag can stand in for; `--base <ref>` names another,
     such as `refs/remotes/origin/main`; a short name must be a branch, and a tag is named in full), never
     from the branch you have checked out, which someone else may have
     prepared. It checks that the receipt is signed by a minter key in `main`'s
     `.mintmark/allowed_signers`, then finds when this exact receipt **reached `main`**: the first
     commit on `main`'s own line of history (its first parents) that brought it in, usually the
     merge of a pull request. That date is set when the change merges, so a branch whose commits
     claim an old date cannot fool it. It refuses a receipt that reached `main` on or after
     `--since`, since the copied key could have made it. This relies on `main` taking changes only
     through merged pull requests, with no force-pushes, which the repository's branch rules
     enforce. Anything that bypasses those rules (a bypass list, such as one for Renovate, or an
     administrator pushing directly) can put a branch's own commits, with whatever dates they claim,
     on `main`'s line of history, and then those dates are what the command sees. Keep bypasses to
     bots that cannot mint, and compare the hash with your record whatever the date says. Run it
     in a full clone: a shallow one makes receipts look newer than they are, so it refuses them.

     **If it warns that the base is not the same commit as `refs/remotes/origin/main`**, your
     local `main` differs from GitHub's as last fetched. It still goes on; it never needs the
     network. Check before you confirm (answer `n`, or leave out `--confirm-sha256`), or, if the
     seal is already written, before you commit it (`git restore` the receipt and delete the seal
     to undo):
     1. Run `git fetch`, then `git status` on `main`.
     2. If `main` is only behind, run `git pull --ff-only` and run the command again.
     3. If `main` has commits of its own (`git log origin/main..main`), find where they came from.
        If you did not mean them, run the command with `--base refs/remotes/origin/main`, which
        reads GitHub's `main` as last fetched.

     It shows that commit, its date and the committer name it records (shown as unverified, since
     anyone can type any name), the minter key and the file's content hash. Compare the hash with
     a record from before the copy (the receipt in `git log -p -- <file>.mint`, or a host's
     `mintmark ledger show`), then confirm with `--confirm-sha256 <hash>` or answer `y`. It
     replaces `<file>.mint` with `<file>.seal`, which keeps the receipt's host, name and rotation,
     so the secret stays forbidden. CI reports it as "vouched for by the operator", and hosts
     deploy it unchanged.

     **If it refuses because the receipt is too new**, in order:
     1. Find a version from before `--since` in Git (`git log -p -- <file>.mint`), restore that
        file and receipt with a `mintmark accept` approval for the rollback, and merge it. Then
        vouch for it: its receipt reached `main` before `--since`, so it passes.
     2. Check a host's ledger (`mintmark ledger show` on the host): the content hash it deployed
        tells you which version is live, and so which one to restore.
     3. Last resort: rotate the secret for real with `mintmark mint --replace` (a forbidden one
        needs an approval), and update whatever it protects.

     Merge change A: CI passes, listing the vouched files as "VOUCHED FOR BY THE OPERATOR".

     **Change B, alone:** remove the old line from `.mintmark/allowed_signers` and nothing else,
     and merge it. Every file left that the old key minted now fails `verify`; after change A
     there are none.

   Delete `signing_key.old` from the data directory once you are done.
4. **Re-pin it on each deploy host** with `mintmark trust add`, checking the fingerprint
   `signing-key show` printed ([On the host itself](#on-the-host-itself)); for a copied key, remove the old line there too.

> A test runs these steps against the test kit's local minter (the `signing_key_file` case)
> on every CI run, including the `valid-before` line above; it does not read this page, so a
> change here needs the test changed too.

**How to tell it worked:** a test mint's response names the new fingerprint, and its files pass
CI's `verify --base`; `mintmark verify` still passes on files the old key minted before the
cutoff.

**If it fails halfway:** a minter whose key and `.pub` do not match refuses to start and says
which is missing; put the pair back together, or move both aside to generate a new pair.

## Recovering an unreadable token store

**When:** the minter logs `token_store_unreadable` and every mint answers `503 not_ready`, or a
token command says `tokens.json` cannot be used. Mintmark never rewrites a store it cannot read,
so nothing is lost until you act.

1. **Read the reason.** The minter logs JSON lines to standard output, so they are in the
   container's log:

   ```bash
   docker logs mintmark 2>&1 | grep -E '"event":"(not_ready|token_store_unreadable|token_store_readable)"'
   ```

   A `not_ready` line lists every reason the minter's trust files were refused, with what to do
   (fix each, then restart). A `token_store_unreadable` line gives the token store's reason and
   needs no restart. The token commands print the same reason.
   - "writable by group or others": `docker exec mintmark chmod 600 /data/tokens.json`. Anyone who
     can write the file could add a token of their own, so check nobody did:
     `docker exec mintmark mintmark token list`, and revoke any token you did not issue.
   - "permission denied": the file belongs to another user, usually because it was restored or
     edited as root. Give the data directory back to the minter's user with a one-off container
     on the same volume (root inside the hardened minter itself has no right to change
     ownership, so `docker exec -u root` does not work), then check it:

     `<data volume>` and `<image>` are the minter's data volume and image; this prints both:

     ```bash
     docker inspect mintmark --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}} {{.Config.Image}}'
     ```

     ```bash
     docker run --rm -u root -v <data volume>:/data --entrypoint /bin/chown <image> -R 65532:65532 /data
     docker exec mintmark mintmark token list
     ```
   - Anything else (not valid, a duplicate, a field out of bounds): the file is damaged. Go on.
2. **Restore `tokens.json` from your backup** of the data directory. Copy it in through the
   minter itself, so the file belongs to the minter's user with mode 0600 (`docker cp` would
   leave it owned by root, which the minter cannot read). The minter reads it on the next
   request; no restart:

   ```bash
   docker exec -i mintmark sh -c 'umask 077 && cat > /data/tokens.json.new && mv /data/tokens.json.new /data/tokens.json' < tokens.json.backup
   docker exec mintmark mintmark token list
   ```
3. **Revoke again everything revoked since the backup was taken.** A backup is a copy from the
   past: a token revoked after it, including every token an emergency stop revoked, is active
   again in the restored copy, and the minter accepts it. Run
   `docker exec mintmark mintmark token list` and revoke each such token by id. If you cannot tell
   what was revoked since, revoke them all
   (`docker exec mintmark mintmark token revoke --all --yes`) and reissue the tokens you need.
   Tokens created since the backup are gone: issue them again.

**With no backup:** the file cannot be rebuilt, because it holds only hashes and no one, not even
Mintmark, can recover a token from its hash. Start a new store instead:

1. **Move the broken file aside**, keeping it for reference:
   `docker exec mintmark mv /data/tokens.json /data/tokens.json.broken`. The minter reads a
   missing store as an empty one on the next request: it is ready again, and every old token is
   refused with `401`.
2. **Issue a new token for each agent** ([Issuing a token](#issuing-a-token)), under the same
   name as before if you like, and replace the token wherever the agent reads it. The new tokens
   have new ids, so receipts made with the old and new tokens stay distinct.

Every old token stops working the moment the file is moved aside, so this is also a safe
emergency stop when `revoke --all` itself cannot run.

**How to tell it worked:** the minter logs `token_store_readable`, and `token list` shows each
token in the state you expect.

## Moving a service

> Walked through by hand against the test kit's minted files in milestone 4 (issue #19). A
> test runs the same commands against the kit on every CI run; it does not read this page, so
> a change here needs the test changed too.

**When:** a service, and its secrets, moves from one host to another.

**You need:** an age identity that can decrypt the source files; your operator key; the target
host in the policy and `.sops.yaml`.

```bash
mintmark move --dry-run hosts/app-host-01/secrets/myapp --to app-host-02
mintmark move hosts/app-host-01/secrets/myapp --to app-host-02
```

Each file goes to the path the policy's path template gives for the new host, with its receipt,
seal or approval unchanged, re-keyed for the new host; sealed files that are not dotenv are
re-sealed. It lists every file and its `rotation: forbidden` secrets. It refuses, changing
nothing, a name the target host already has, a host missing from the policy or `.sops.yaml`, or a
target path that already holds a different file.

Commit the moved files together with the compose changes, in one commit (F69). **CI** lists
them as `moved`. **If it fails halfway:** run the same command again; it copies, re-keys,
re-seals and only then removes each source.

## Approving a forbidden rotation

> Walked through by hand against the test kit's minted files in milestone 4 (issue #19). A
> test runs the same commands against the kit on every CI run; it does not read this page, so
> a change here needs the test changed too.

**When:** a secret marked `rotation: forbidden` must change on purpose, or any rotation must be
rolled back, for example because the new value broke the service on its host (F83). CI refuses
an older file put back without an approval, `rotation: allowed` or not: a value replayed from the
repository's history looks exactly like a rollback (F46).

1. Make the change on a branch: re-mint the secret, or restore the older file and its receipt
   (`git checkout <commit> -- <file> <file>.mint`, from a commit before the rotation).
2. Approve exactly that change:

   ```bash
   mintmark accept --reason "re-encrypting the store" hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops
   ```

   It compares the file with the base branch (`--base`, default `refs/heads/main`: your local
   `main`, by its full name, which no tag can stand in for), shows the secret, both content hashes
   and times, writes `<file>.accept`, signed by you, and brings the folder's `mintmark.index` up
   to date (a restored older file is not listed yet), ending with `verify` passing. It refuses
   when there is nothing to approve. If it warns that the base is not the same commit as `refs/remotes/origin/main`, run
   `git fetch` and `git status` and bring `main` up to date, or pass `--base
   refs/remotes/origin/main`, as in "Replacing the minter's signing key".
3. Commit the `.accept` file and the index with the change (`git add -A`).

**How CI reacts:** the change is listed first, as `ROTATED (rotation: forbidden, approved:
<reason>)` (or `rotation: allowed` for a rollback of an allowed secret). An approval matches only its exact old and new content, so it cannot be reused. **How
the hosts react:** `render` checks the approval against your pinned key, deploys the new value and
records it in the host ledger as rotated (approved).

**If it fails halfway:** run `mintmark accept` again after any further change to the file; a
mismatch names the field that differs.

## Deleting a forbidden secret or retiring a service

**When:** a service is being removed, or a `rotation: forbidden` secret is no longer used.
Deleting a forbidden secret makes whatever it protected unreadable, so CI refuses the deletion
without your signed approval. Secrets marked `rotation: allowed` need nothing: delete them.

1. On a branch, delete the secret file and its receipt (and the service, if it is going). An
   `.accept` or `.seal` left beside the file from its past is removed by the next step.
2. Approve the deletion:

   ```bash
   mintmark accept --reason "myapp retired" hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops
   ```

   It sees the file is gone here but present on `main`, shows the secret and its content hash,
   writes `.mintmark/deleted/app-host-01/MYAPP_DATA_KEY.delete`, signed by you, removes any
   approval or seal left beside the file (`removed ...`), takes the file out of its folder's
   `mintmark.index` (`updated ...`), and ends with `verify` passing. Without
   `--reason` on a terminal it asks for one, and it asks before writing (`--yes` skips that).
3. Commit the deletion, the `.delete` file and the index together (`git add -A`), and merge.
4. **Let every host that held the secret deploy the change.** Each one marks the secret retired
   in its ledger.
5. **Only then**, if you want to reuse the name, mint it again in a later change. A host that sees
   the deletion and a new secret of the same name in one deploy refuses it, and needs
   `mintmark ledger accept` ([A deploy was refused](#a-deploy-was-refused)).

**How CI reacts:** the deletion is listed first, as `APPROVED DELETION (rotation: forbidden, by
<you>: <reason>)`. Without the approval, it fails and names the `mintmark accept` command.

**Pruning `.mintmark/deleted/`:** a `.delete` file may be removed once every host that held the
secret has deployed it. A new or rebuilt host never needs one. A host that missed it fails safe:
it refuses a later reuse of the name, naming the approval and `mintmark ledger accept`. The
path names the host the secret was first minted for, not where it lived last, so deleting a
secret that had moved replaces any earlier approval for the same name there; a host that had
not yet deployed the earlier one fails safe in the same way.

**If it fails halfway:** run `mintmark accept` again. It writes a fresh approval in place of the
old one; commit the latest.

## Reusing a name a secret moved away from

**When:** a forbidden secret was moved to another host ([Moving a service](#moving-a-service)),
and you want a new secret for the host it left.

**Give the new secret a new name.** A minted secret is known by two things its receipt records,
signed by the minter: the host it was first made for, and its name. Moving it changes where it
lives, not that signed record, so after `myapp` moves from app-host-01 to app-host-02 its
`MYAPP_DATA_KEY` is still "made for app-host-01". A new `MYAPP_DATA_KEY` for app-host-01 would
be a second secret with the same identity, and CI refuses it ("two receipts ... have the same
minted_for and name") before any host sees it. Nobody can re-sign the old receipt to say
otherwise, so this holds while the moved secret exists.

The app does not have to change: Compose maps a secret to the name the app reads. Mint the new
secret under a new name that still starts with the service's prefix (the minter refuses any
other), say `MYAPP_DATA_KEY_2`, and in the app's compose file write:

```yaml
services:
  myapp:
    environment:
      DATA_KEY: ${MYAPP_DATA_KEY_2}
```

The app still sees `DATA_KEY`. If the moved secret is later deleted with an approval
([Deleting a forbidden secret](#deleting-a-forbidden-secret-or-retiring-a-service)), its name is
free again.
