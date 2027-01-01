# Operator guide

Runbooks for the operator: the person who holds the operator key, signs the policy and
`.sops.yaml`, seals hand-written secret files and approves deliberate changes. Each runbook says
when to use it, what you need, the exact commands, what each step changes, what to commit, how
CI and the hosts react, how to tell it worked, and what to do if it stops halfway.

Day to day, none of them are needed: an agent mints, CI verifies, and each host renders on
deploy. They are here for the rare day something is refused or a key may have leaked, and each
one can be followed start to finish without help. To install the pieces, see the
[install guides](../README.md#get-started); for how it all fits, [How it works](how-it-works.md).

Every command here that changes files can be run with `--dry-run` first, and asks before it
changes anything unless given `--yes`. Every command that changes the repository finishes by
running `mintmark verify`, and running it again after an interruption is safe. Examples use the
hosts `app-host-01`, `app-host-02` and `lab-host` of the [local test kit](reference/test-kit.md),
against which every runbook can be tried.

## If this happens

Find what you see, and follow the link. A refusal or error that has a runbook also names it in
its own message (`docs/operator-guide.md, "<runbook>"`).

**CI (`mintmark verify --base`) failed**

- `trust-files`: "trust file changed: needs operator review": a change to `.mintmark/` or
  `.sops.yaml` that the base branch's keys cannot vouch for. On a new repository:
  [First setup](#first-setup). Adding or removing an operator key:
  [Adding or retiring an operator key](#adding-or-retiring-an-operator-key). A new minter key:
  [Replacing the minter's signing key](#replacing-the-minters-signing-key).
- `rotation`: a `rotation: forbidden` secret has new content, or a secret's receipt is older than
  the one it replaces: [Approving a forbidden rotation](#approving-a-forbidden-rotation). A
  forbidden secret was deleted: [Deleting a forbidden secret or retiring a service](#deleting-a-forbidden-secret-or-retiring-a-service).
  A new secret for a name a forbidden secret moved away from:
  [Reusing a name a secret moved away from](#reusing-a-name-a-secret-moved-away-from).
- `signature` on receipts after the minter's key changed:
  [Replacing the minter's signing key](#replacing-the-minters-signing-key).
- `signature`, `content-hash` or `names` on a hand-written file you edited:
  [Editing a hand-written secret](#editing-a-hand-written-secret).
- `recipients` after a host was added, rebuilt or moved: [Adding a host](#adding-a-host),
  [Rebuilding a host](#rebuilding-a-host), [Moving a service](#moving-a-service).
- "is shallow", or the base cannot be found: [CI setup](install/ci.md).
- Anything else: [the verify reference](reference/verify.md#checks-in-order) lists every check.

**A deploy stopped (`mintmark render` exited non-zero)**

- A ledger refusal (a forbidden secret changed, an older value came back, a deleted forbidden
  name returned): [A deploy was refused](#a-deploy-was-refused).
- "no ledger at": a new or rebuilt host needs its first render by hand:
  [Rebuilding a host](#rebuilding-a-host), or for a new host [deploy hosts](install/deploy-host.md#4-start-the-ledger).
- "permission denied" on the ledger, or "detected dubious ownership": `render` ran as the wrong
  user: [deploy hosts](install/deploy-host.md#2-choose-the-deploy-user).
- `compose-value`, a hand-written value Docker Compose would change:
  [Editing a hand-written secret](#editing-a-hand-written-secret).
- An `--out` or temporary file Git would commit: [Deploying with render](#deploying-with-render).
- "no secret file here belongs to the service", or "this folder holds no dotenv secret file": check the
  spelling of `--service` and `--dir`: [Deploying with render](#deploying-with-render).
- "the ledger was saved and records this deploy, but": the `.env` could not be written. Fix the cause (a
  full disk, the folder's permissions), then deploy the same revision again, not an earlier one.
- The host has a new age key: [Rebuilding a host](#rebuilding-a-host).

**Minting failed (`mintmark mint`, or the API)**

- `401 unauthorized`: the token is wrong, revoked or expired:
  [Rotating a token](#rotating-a-token), or [Issuing a token](#issuing-a-token).
- `403 host_not_permitted`: the token does not cover that host, or the host's `.sops.yaml` rule
  does not fit: [Issuing a token](#issuing-a-token), [Adding a host](#adding-a-host).
- `503 not_ready`: see *The minter* below.
- "already exists for <host> in <file> (moved there)": the name belongs to a secret that moved:
  [Reusing a name a secret moved away from](#reusing-a-name-a-secret-moved-away-from).
- CI refuses what the minter just minted, after a re-key:
  [Updating the minter after a re-key](#updating-the-minter-after-a-re-key).

**The minter**

- Not ready after a first start, or unhealthy in Docker: [First setup](#first-setup), step 6.
- `token_store_unreadable`: [Recovering an unreadable token store](#recovering-an-unreadable-token-store).
- `mintmark minter-status` or `rekey --server` says "out of date":
  [Updating the minter after a re-key](#updating-the-minter-after-a-re-key).
- A changed `mintmark.yaml`, policy or `operator_signers` not in use yet:
  [Reloading configuration and trust files](#reloading-configuration-and-trust-files).
- `tls_certificate_expiring`, or unhealthy after a certificate renewal:
  [Replacing the TLS certificate](#replacing-the-tls-certificate).
- `audit_file_large` or `audit_write_failing`: [the minter guide](install/minter.md#7-watch-it).
- Its data directory is lost: [Replacing the minter's signing key](#replacing-the-minters-signing-key)
  and [Recovering an unreadable token store](#recovering-an-unreadable-token-store).

**A key or token may have leaked**

- An operator key: [Revoking a compromised operator key](#revoking-a-compromised-operator-key).
- A token: [Revoking a token](#revoking-a-token) (`token revoke --all` stops every token at once).
- The minter's signing key, or its data directory or a backup of it:
  [Replacing the minter's signing key](#replacing-the-minters-signing-key).
- A host's age key: [Rebuilding a host](#rebuilding-a-host), then
  [shut the old key out](#if-a-removed-key-may-have-leaked) and rotate what it could read, in that order.

**Planned changes**

- Adopting Mintmark in a repository: [First setup](#first-setup).
- A new deploy host: [Adding a host](#adding-a-host). A rebuilt one:
  [Rebuilding a host](#rebuilding-a-host). Everyday deploys:
  [Deploying with render](#deploying-with-render).
- A service moving host: [Moving a service](#moving-a-service). Removing one:
  [Deleting a forbidden secret or retiring a service](#deleting-a-forbidden-secret-or-retiring-a-service).
- Changing a value a person sets by hand: [Editing a hand-written secret](#editing-a-hand-written-secret).
- A forbidden secret must change, or a rotation be rolled back:
  [Approving a forbidden rotation](#approving-a-forbidden-rotation).
- Operator keys: [Adding or retiring an operator key](#adding-or-retiring-an-operator-key),
  [Replacing an operator key](#replacing-an-operator-key). The master key:
  [Adding or replacing the master key](#adding-or-replacing-the-master-key).
- Tokens: [Issuing a token](#issuing-a-token), [Rotating a token](#rotating-a-token),
  [Revoking a token](#revoking-a-token).
- After merging a `.sops.yaml` or policy change:
  [Updating the minter after a re-key](#updating-the-minter-after-a-re-key).
- A new minter key on schedule: [Replacing the minter's signing key](#replacing-the-minters-signing-key).

## First setup

**When:** adopting Mintmark in a repository that keeps SOPS-encrypted secrets, up to pinning
your key on each host.

**You need:** your operator key; an age identity that is (or will be) an operator recipient;
push access to the repository.

**Why the order matters:** nothing on the base branch can vouch for the first operator key, so you
review and merge the first trust files yourself. The CI check comes only once the minter's key is
recorded (step 8): `verify --base` cannot run without it. From then on, CI checks everything against
the keys the base branch holds.

**Two kinds of key are easily confused here.** Your *operator key* is the SSH key you made on your
workstation: it approves. *Operator recipients* are age public keys (`age1pq1...`): they open secret
files, and are most likely in your `.sops.yaml` already. The SSH key or its fingerprint never goes
in a list of recipients.

1. **Write the trust files**, in a change of their own. Work at the top of your own repository's
   checkout: `.mintmark/` belongs there, beside `.sops.yaml`.

   Add these lines first, so that Git never alters a byte of what you are about to sign, and never commits a
   rendered `.env`: [gitattributes](../examples/integration/gitattributes) to `.gitattributes`, and
   [gitignore](../examples/integration/gitignore) to `.gitignore`.

   Then trust your key, with your own name in place of `YOURNAME`, in lower case:

   ```bash
   mintmark trust add-operator --out .mintmark/operator_signers --name YOURNAME "$(cat ~/.ssh/mintmark-operator.pub)"
   ```

   It shows the key's type and fingerprint and asks, then makes `.mintmark/` if it is missing. The
   entry is for the operator namespaces only, so the key can never sign a receipt.

   Write `.mintmark/policy.yaml`. Change the lines marked `CHANGE` and leave the rest:

   ```yaml
   repository: acme/infra                     # CHANGE: this repository, exactly as GitHub shows it
   output:
     path_template: "hosts/{host}/secrets/{service}/{name}.env.sops"
   sops_config_file: /repo/.sops.yaml         # inside the minter's container: leave it
   operator_recipients:                       # CHANGE: your own age public keys, from .sops.yaml
     - age1pq1...
   hosts:                                     # CHANGE: each deploy host, by its folder's name
     app-host-01:
       recipients: sops_config                # its keys come from .sops.yaml
   ```

   `mintmark sign` adds two more lines, `serial` and `sops_config_sha256`: do not write them. The
   name is compared exactly, upper and lower case included; after renaming or moving the repository,
   update `repository:` and sign again. Every other key is in
   [the policy format](reference/policy-format.md).

   Last, make each rule in `.sops.yaml` cover its host's **whole folder**, so that minted files match it
   too, and list the host's key and every operator recipient:

   ```yaml
   # before: only the one file
   - path_regex: ^hosts/app-host-01/\.env\.sops$
   # after: everything below the host's folder
   - path_regex: ^hosts/app-host-01/.*
     age: >-
       age1pq1<the host's key>,
       age1pq1<your key>
   ```

2. **Check, then sign, the policy and `.sops.yaml`:**

   ```bash
   mintmark policy check
   ```

   Expected: 0 errors, 0 warnings, and for each host the number of recipients you meant. It also says
   the two signatures are missing, which is right: you have not signed yet. Then:

   ```bash
   mintmark sign .mintmark/policy.yaml .sops.yaml
   ```

   It runs the same check first and signs nothing if it fails; on success it writes
   `.mintmark/policy.yaml.sig` and `.sops.yaml.sig`. One touch per file with a security key. From now
   on, changing even a comment in either file means signing again.

3. **Commit and merge steps 1 and 2 alone.** Review the diff yourself: nothing else can vouch for it
   yet. (Only if CI already runs Mintmark does `verify --base` fail here, with "trust file changed:
   needs operator review": merge it deliberately.)

4. **Seal the existing hand-written files**, in a second change.

   `seal` decrypts nothing, so it cannot see a value Docker Compose would change
   ([Choosing a hand-written value](#choosing-a-hand-written-value)); `render` would then refuse
   that file at its first deploy. So check each dotenv file first. This prints only the names of
   the variables to change, never a value:

   ```bash
   sops decrypt --input-type dotenv --output-type dotenv hosts/app-host-01/.env.sops | grep -v '^#' \
     | grep -E '\$[${]|\$.*'\''|'\''.*\$|\$.*\\$|\\n|=["'\'']|=[[:space:]]|[[:space:]]$|[[:space:]]#' | cut -d= -f1
   ```

   No output means the file is fine. For each name printed, change the value with
   `mintmark edit <file>`, which checks it again, says which rule it breaks, and seals the file when you
   save. A value written for Compose today, in quotes or with `$$` to mean one `$`, is printed
   too: write it plainly, without the quotes and with one `$`, and `render` adds the quotes it needs.
   Then seal the rest:

   ```bash
   mintmark seal --all
   ```

   It checks each SOPS file that has neither a receipt nor a seal as `verify` would (recipients,
   names, no plaintext value) and refuses all of them if any is wrong, then writes a
   `<file>.seal` beside each, signed by you. `edit` and `seal` end by running `mintmark verify`,
   which passes, and notes that there is no `.mintmark/allowed_signers` yet: that comes in step 7.
   Commit the files and their seals, and merge.

5. **Pin your key on each deploy host**, by hand, from the key you hold, never from the
   repository:

   ```bash
   sudo mkdir -p /etc/mintmark
   sudo mintmark trust add-operator --out /etc/mintmark/operator_signers --name YOURNAME "<public key line>"
   ```

   Check the fingerprint it shows against `ssh-keygen -lf ~/.ssh/mintmark-operator.pub`. (This can
   wait until you [set up the host](install/deploy-host.md), which also shows doing it from your
   workstation.)

6. **Start the minter and trust your key on it.** Deploy the container as in
   [install/minter.md](install/minter.md), with an empty `/data`. Its `healthcheck:` runs `mintmark healthcheck`, so
   Docker and Komodo show the container unhealthy until the minter is ready (warnings do not
   count). The test kit's `compose.yaml` is a working example. It starts, generates its signing key, and stays **not ready** until it trusts an operator key:

   ```bash
   docker exec mintmark mintmark operator-key add --name YOURNAME "<public key line>"
   docker kill --signal HUP mintmark   # load now rather than at the next check; the log says "ready"
   ```

   `docker logs mintmark` says why it is not ready, if it still is not (a missing signature, a
   policy check failure, a serial lower than the last it loaded).

7. **Record the minter's signing key** in the repository, so CI can check receipts:

   ```bash
   docker exec mintmark mintmark signing-key show
   ```

   prints its name, public key, fingerprint and the `allowed_signers` line. Note the fingerprint.
   Add the line to `.mintmark/allowed_signers` and merge it, before any minted file. Deploy hosts
   pin the same key with `mintmark trust add`, checking this fingerprint
   ([deploy hosts](install/deploy-host.md#3-pin-the-minters-key-and-yours)).

8. **Make `mintmark verify --base "refs/remotes/origin/<target branch>" --repository "$GITHUB_REPOSITORY"` a required check**
   (the base named in full: a short name must be a branch, and a tag is named in full), with a `CODEOWNERS` rule
   naming you for `.sops.yaml`, `.mintmark/` and `.github/` (the workflows and `CODEOWNERS`
   itself), and the branch rule's *Require review from Code Owners* on.
   [The CI guide](install/ci.md) has the workflow (Mintmark's Action on GitHub, or a recipe for any
   other CI) and the settings.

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
signatures valid; `mintmark verify` passes; the CI run of step 10 passes.

**If it fails halfway:** every step can be run again. `seal --all` leaves a seal that still
matches alone; `sign` replaces a signature. If `policy check` fails, fix the policy or
`.sops.yaml` as its messages say and run `sign` again.

### Where the policy lives

The policy says which hosts exist and who can decrypt their files. Keep it **in the repository,
at `.mintmark/policy.yaml`** (recommended): every command finds it, and CI checks its signature
and rules on every change. A change to it passes CI when it is signed by an operator key already
on the base branch.

It can also live **elsewhere**, for example beside a minter installed by hand: set
`MINTMARK_POLICY=/path/to/policy.yaml` on your workstation (read by `policy check`, `sign`,
`rekey` and `move`), or pass `--policy`. `mintmark verify` never reads `MINTMARK_POLICY`, so CI's
answer never depends on a workstation setting, and CI then leaves the policy out of its checks.

> **Warning: this protects you less.** With no policy in the repository, CI cannot tell whether
> `.sops.yaml` is the one you last signed. A pull request that restores an older, validly signed
> `.sops.yaml` from Git history (one that still lists a key removed because it leaked, say)
> passes CI. Only the minter refuses it, when it next loads `.sops.yaml`, and until then the
> change can be merged and reach hosts through `render`. `verify --base` also refuses a
> `--policy` outside the repository, having no base copy to compare it with. If you keep the
> policy elsewhere, review every `.sops.yaml` change by hand.

Every command prints the policy it used, so a stale copy cannot go unnoticed.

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

4. **Set the host up**, once the change is merged: install `mintmark` and `sops`, pin the
   minter's key and yours, and start its ledger, as [deploy hosts](install/deploy-host.md) shows.

**How CI reacts:** `verify --base` accepts the changed `.sops.yaml` and policy because a base
operator key signed them, and runs `policy check` on the policy.

**How the minter reacts:** it mints for the new host only after it loads the new `.sops.yaml` and
policy: [Updating the minter after a re-key](#updating-the-minter-after-a-re-key) after the merge
`rekey` reminds you, and with `--server` checks it for you.

**If it fails halfway:** run `mintmark rekey` again; it signs only what is unsigned or changed.

**How to tell it worked:** the host's first render prints each secret as `new`, and
`mintmark ledger show` on the host lists them.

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

- **Check the service's name.** `render` stops when it finds nothing for a service this host has never
  deployed. With `--include` it goes on and prints "note: no minted file here belongs to the service":
  normal when all of that app's secrets are hand-written, otherwise a misspelled `--service`, and the
  `.env` lacks its minted secrets. An app with no secrets needs no `render` in its deploy.
- **One folder per app.** Give each app its own `--out`, so each `.env` holds only that app's
  secrets.
- **Run `render` as the same user as Compose.** The `.env` belongs to whoever runs `render`, with
  mode `0600`, so Compose must run as that user to read it.
- **Name each secret in the compose file.** The `.env` (or Komodo's `--env-file`) only fills
  `${NAME}` in the compose file; nothing reaches a container unless the file names it. Pass each
  as `NAME: ${NAME:?minted by Mintmark}` under the service's `environment:`: with `:?`, Compose
  refuses to start the app when a secret is missing, instead of starting it with an empty value.
- **Keep `--out` outside the checkout**, or ignored by Git: add its name, and `*.mintmark-tmp-*`
  for the temporary file `render` writes beside it, to the repository's `.gitignore`. `render`
  refuses an `--out`, or a temporary file beside it, that Git would commit, and names the line to
  add.

**With Komodo:** `render` is each stack's pre-deploy command, run inside the Periphery container
(`mintmark render --dir .. --service myapp --out mintmark.env`), and `mintmark.env` is an
additional env file with tracking turned off, so Komodo never stores or shows a value. The setup,
once per host, is in [deploy hosts](install/deploy-host.md#with-komodo). A non-zero exit from
render stops the deploy, leaving the running containers as they were: see
[A deploy was refused](#a-deploy-was-refused).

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

     Run it as the deploy user, as above, never with plain `sudo` ([why](install/deploy-host.md#2-choose-the-deploy-user)).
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
that but one pending acceptance. `mintmark ledger show` lists what is pending. If the change is
abandoned instead, the next deploy that covers the secret and does not bring the accepted content
drops the acceptance and says so, so it can never pass that content later.

## Rebuilding a host

**When:** a host gets a new age key: rebuilt, reinstalled, or its key replaced.

**You need:** the host's new age public key; an age identity that can decrypt the host's files
(an operator recipient); your operator key.

1. Replace the host's old key with the new one in its `.sops.yaml` rule (or in the policy, for an
   inline host such as `lab-host`).
2. Run `mintmark rekey`. It shows per host the recipients added and removed, signs `.sops.yaml`
   (and the policy, if you changed it), runs `sops updatekeys` on exactly the files whose
   recipients differ, re-seals sealed files that are not dotenv, and runs `verify`. Receipts and
   dotenv seals do not change: their hash leaves out the recipient lines.
3. Commit everything it changed, alone.

**How CI reacts:** the files are listed as `re-keyed`; it fails a file whose recipients still do
not match the new rules, with a hint to run `mintmark rekey`.

**How the hosts react:** the rebuilt host can decrypt with its new key once the change is
deployed. The removed key can still decrypt the copies in Git history: if it may have leaked, go on
with [the next section](#if-a-removed-key-may-have-leaked).

**On the host:** a rebuilt host has no ledger. Set it up again as in
[deploy hosts](install/deploy-host.md) (with Komodo, its *With Komodo* steps): pin the keys,
make `/var/lib/mintmark` owned by the deploy user, and run the first render as the deploy user
after `mintmark ledger init`. If you restored
`/var/lib/mintmark` from a backup, skip `ledger init`: secrets rotated since the backup show as
rotated, and a forbidden one that changed is refused as usual.

**If it fails halfway:** run `mintmark rekey` again. For a sealed YAML, JSON or INI file
interrupted between re-keying and re-sealing, `rekey` kept a copy of its old ciphertext in
`~/.local/state/mintmark/pending/` and re-seals it only if nothing but the recipients changed;
otherwise it stops, names the file, and asks you to check it and run `mintmark seal` on it.

### If a removed key may have leaked

This holds for any age key you remove from a file: a host's, an operator's or the master key's.
Re-keying keeps each file's data key, the key its values are encrypted with. Whoever has the removed key and
the repository can take the data key from an old copy in Git history, and with it open the sealed
file as it is now and **any value you add later**. So the order matters: a new data key first, new
values after.

1. Commit the re-key.
2. Give each **sealed** file that lost the key a new data key, and seal it again. `rekey` prints these
   lines ready to paste, one for each file, for the repository's root:

   ```bash
   sops rotate -i --input-type dotenv --output-type dotenv hosts/app-host-01/.env.sops && mintmark seal hosts/app-host-01/.env.sops
   ```

   It needs an age identity that can decrypt the file, as `rekey` did. Values stay the same. Commit
   the result.
3. Only now change every value in those files: get a new one from whoever issued it (a vendor's
   token, for example) and enter it with `mintmark edit`.
4. Replace each **minted** secret with `mintmark mint --replace`. Its new file has a new data key, so
   step 2 is not needed. A `rotation: forbidden` one needs
   [an approval](#approving-a-forbidden-rotation), and its data re-encrypted first.

**How to tell it worked:** `mintmark verify` passes, and `git log -p` on a sealed file shows its
recipient lines and every encrypted value changed in step 2.

If you lost the message, the commit that re-keyed shows which files lost the key: `git show --stat`.

## Updating the minter after a re-key

**When:** after any change to `.sops.yaml` or the policy is merged (a host added, rebuilt or
retired, an operator recipient changed), or when `mintmark rekey --server` or
`mintmark minter-status` says the minter is out of date.

**Why:** the minter encrypts to the recipients of the `.sops.yaml` and policy it has loaded. Until
it loads the new ones it keeps encrypting to the old recipients, and CI then refuses what it mints
.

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
value that Compose would change even so, such as one with a quote at its start or a space at
either end. A `$` is fine, as in a password hash: `render` writes that value in single quotes. The message names the variable and the reason, never the value: change
the password, or pick one without those characters (see
[Choosing a hand-written value](#choosing-a-hand-written-value)). Closing the editor without changes
changes nothing. A new path is created with the recipients `.sops.yaml` gives it. Minted files
are refused.

In a YAML, JSON or INI file, a key ending `_unencrypted` stays readable in Git: that is SOPS's own
convention, for notes and settings that are not secret. `edit` and `seal` list those keys, such as
`readable in Git: smtp.note_unencrypted`. If one of them is a secret, rename the key and edit again; if you
had already committed it, replace the secret, because Git history keeps the old one. `render` does not
deliver these files, only dotenv ones.

**In a checkout several users share,** such as you and an agent with its own account, Git gives each file it
writes to whoever ran it. Any of you can still `seal` and `edit` it, whoever owns it, when you share a
group that can write. Set that up once, at the top of the checkout:

```bash
sudo chgrp -R <group> .
sudo chmod -R g+rwX .
sudo find . -type d -exec chmod g+s {} +      # new files keep the group
git config core.sharedRepository group
```

Then set `umask 002` for every one of them (in the shell profile, or a service's own settings):
otherwise the next `git pull` writes files the group can read and not write. The new seal belongs to whoever ran `edit`,
with the same group and mode. If the file or its seal could not be written, `edit` says so before it opens
the editor.

Commit the file and its `.seal`. **CI** lists the file as `changed`. **How to tell it worked:**
`mintmark verify` passes.

**If it fails halfway:** `verify` fails until the file is sealed. If the edit was saved but sealing was
refused (a duplicate variable name, a plaintext value, a value Docker Compose would change), fix the
file with `mintmark edit` again. If the edit was saved but the seal could not be signed or written (no touch
on the security key, a full disk), fix that and run `mintmark seal <file>`.

### Choosing a hand-written value

Docker Compose reads the `.env` that `render` writes and changes some values on the way to the
app: it reads `$` as the start of another variable's name, removes a quote at the start of a value
and spaces at either end, and ends the value at a space followed by `#`. The app would then get a
different password from the one you typed, with no error.

A `$` is handled for you: `render` writes that value in single quotes, so Compose passes it on
unchanged. Type the value plainly, with no quotes and no doubled `$`. The rest, `edit` refuses to
seal and `render` refuses to deploy. Two more are refused to be safe, though Compose leaves them
alone: a tab before `#`, and `\n` typed as a backslash then `n`, which `sops` stores as a line break.

| Accepted anywhere in the value | Refused |
|---|---|
| Letters, digits | `$$` or `${`, which a plain `.env` gives another meaning |
| `$`, except as on the right | `$` in a value that also holds `'`, or that ends with `\` |
| `- _ . , : ; ! ? @ % ^ & * + = ~ / \ \| < > ( ) [ ] { } ` and backticks | `\n` (a backslash then `n`), or a line break |
| `'` and `"` after the first character | `'` or `"` as the first character |
| `#`, unless a space or tab comes just before it | A space or tab before `#` |
| Spaces and tabs between other characters | A space or tab at the start or end |

**Passwords from a password manager.** Most generators cannot leave out one symbol, so the
simplest safe setting is **letters and digits only, 32 characters long**. That is about 190 bits,
far more than any attacker can guess, and longer than a 20-character password with symbols. If
a service insists on a symbol, keep symbols on and generate again whenever the result is
refused. A passphrase (several random words) is fine, with spaces or `-` between the words, as
long as no word starts with `#`.

**A password hash** (Argon2, bcrypt) always holds `$`: paste it as the tool printed it, for example
`APP_PASSWORD_HASH=$argon2id$v=19$...`. If the app's own instructions say to quote it or double each `$`
for Docker Compose, do not: `render` does that part.

**A value you cannot choose** that is refused (a vendor's API key that starts with a quote, say): ask
the vendor for a new one.

## Adding or retiring an operator key

**When:** adding a second key (recommended: a spare security key, or an offline key file in your
password manager), or retiring a healthy key you no longer use.

**Adding a key**, in all three places:

```bash
docker exec mintmark mintmark operator-key add --name YOURNAME "<public key line>"        # the minter
sudo mintmark trust add-operator --out /etc/mintmark/operator_signers --name YOURNAME "<public key line>"   # each host
mintmark trust add-operator --out .mintmark/operator_signers --name YOURNAME "<public key line>"            # the repository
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

Each signed policy must have a greater `serial` than the last, in CI and at every minter.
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
if your everyday age identity is lost.

1. Make it offline: `age-keygen -o master.age` (post-quantum by default from age 1.4.0), and keep
   the identity file somewhere safe and offline. Only its public key goes in the repository.
2. Add (or replace) it under the policy's `operator_recipients`, in every `.sops.yaml` rule, and
   in every inline host's recipients in the policy.
3. Run `mintmark rekey`: it signs both files and re-keys every file of every host.
4. Commit the result alone. If you replaced a master key that may have leaked, go on with
   [If a removed key may have leaked](#if-a-removed-key-may-have-leaked).

**How to tell it worked:** `SOPS_AGE_KEY_FILE=master.age sops decrypt --input-type dotenv
--output-type dotenv <file> > /dev/null && echo decrypts` prints `decrypts` (without showing the
values), and `mintmark verify --base refs/heads/main --repository <owner>/<name>` lists every file as
`re-keyed`.

## Issuing a token

**When:** an agent or a person needs to mint secrets for one or more hosts.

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
want a new one on schedule, or it may have been copied. The key is replaceable, not
precious: losing it costs a re-pin, never a secret. **A copied key is different**: follow the
steps below, but at step 3 remove its line rather than date it, and re-mint (see step 3).

This is also how a minter set up before Mintmark 1.2.0 gets a post-quantum key: an upgrade never
changes its key. Nothing requires it. Your operator key can stay as it is.

**You need:** your operator key, to merge the trust-file change; and Mintmark 1.2.0 or later
**everywhere a receipt is checked: CI and every deploy host first, then the minter**. A new key is
post-quantum by default (`ssh-mldsa44-ed25519`), and an older `mintmark` refuses the line that trusts it,
so CI and the hosts' deploys would stop. To keep Ed25519, set `signing_key_type: ed25519` in
`mintmark.yaml` before step 1.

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
   ssh-keygen -q -t mldsa44-ed25519 -N "" -C mint-01 -f <signing_key_file>
   ```

   That type needs OpenSSH 10.6 or later (`ssh -V`), which the minter's image has; `-t ed25519`
   works everywhere.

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
   `signing-key show` printed ([deploy hosts](install/deploy-host.md#3-pin-the-minters-key-and-yours)); for a copied key, remove the old line there too.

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
nothing, a name the target host already has, a host missing from the policy or `.sops.yaml`, a
target path that already holds a different file, or two files that would land on the same path.

The old host's key can still open the old copies in Git history and, for a **sealed** file, through
them the moved file too. If that key may have leaked, or the old host should not see later values, run
the commands `move` prints: [If a removed key may have leaked](#if-a-removed-key-may-have-leaked).

Commit the moved files together with the compose changes, in one commit. **CI** lists
them as `moved`. **If it fails halfway:** run the same command again; it copies, re-keys,
re-seals and only then removes each source. If every source is already gone, the message names the
commands that finish it instead: `mintmark index`, then `mintmark verify`.

## Approving a forbidden rotation

> Walked through by hand against the test kit's minted files in milestone 4 (issue #19). A
> test runs the same commands against the kit on every CI run; it does not read this page, so
> a change here needs the test changed too.

**When:** a secret marked `rotation: forbidden` must change on purpose, or any rotation must be
rolled back, for example because the new value broke the service on its host. CI refuses
an older file put back without an approval, `rotation: allowed` or not: a value replayed from the
repository's history looks exactly like a rollback.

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
be a second secret with the same identity: `mintmark mint` refuses it before asking the minter
("MYAPP_DATA_KEY already exists for app-host-01 in ... (moved there)"), and CI refuses one made
another way ("two receipts ... have the same minted_for and name") before any host sees it. Nobody can re-sign the old receipt to say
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
