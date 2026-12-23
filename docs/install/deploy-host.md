# Setting up a deploy host

A deploy host runs your apps. On every deploy, `mintmark render` checks each secret file in the
repository against keys pinned on the host, decrypts it with the host's own age key and writes the
app's `.env`. If anything is wrong it writes nothing, and the deploy stops with the running
containers unchanged. This guide sets one host up, once.

Before you start, the host must be in your repository's policy and `.sops.yaml`
([Adding a host](../operator-guide.md#adding-a-host)), and you need the minter's fingerprint
(`mintmark signing-key show` on the minter's host) and your operator public key.

## 1. Install `mintmark` and `sops`

Download and check the release exactly as [on your workstation](workstation.md), steps 1 and 2,
with `OS=linux` and the host's architecture. Then install the binary, and `sops` from the same
checked archive, at the version it pins:

```sh
tar -xzf "mintmark_${VERSION}_linux_${ARCH}.tar.gz"
sudo install -m 0755 mintmark /usr/local/bin/mintmark
sudo ./install-tools.sh --sops-only         # sops, checked against its pinned checksum
```

(The `.deb` or `.rpm` package installs `mintmark` too; you still need `install-tools.sh
--sops-only` for `sops`.) For Komodo, install both into one folder that Periphery's container can
mount instead: `sudo install -D -m 0755 mintmark /opt/mintmark/bin/mintmark` and
`sudo ./install-tools.sh --sops-only --prefix /opt/mintmark/bin`.

**With several hosts, or none you want cosign on,** check the release once on your workstation, then
copy `mintmark` and `sops` from there (`scp`, same architecture) and install them with
`sudo install -m 0755`. Nothing updates them by itself: replace both on every host when you upgrade.

The host also needs **`git`**, from its packages, and **the host's age key** where `sops` finds
it: `SOPS_AGE_KEY_FILE` set to its path wherever `render` runs.

## 2. Choose the deploy user

The deploy user runs `render` and Docker Compose on every deploy. They must be the same user,
since the `.env` is readable only by its owner. For Komodo it is the user Periphery runs as, root
unless you changed it. The host's age key must be readable by it.

The host's checkout of the repository (here `/srv/infra`) is cloned and pulled by the deploy user,
so it owns it: Git refuses to read a checkout another user owns ("detected dubious ownership"),
and `render` shows that message.

**Run every `render` and `ledger` command as the deploy user**, never with plain `sudo`: they
rewrite the host ledger, and a ledger written by root stops every later deploy with "permission
denied". On a plain host, from the checkout:
`sudo -u deploy env SOPS_AGE_KEY_FILE=/etc/age/host.key mintmark <command> ...` (here `deploy` is
the deploy user).

## 3. Pin the minter's key and yours

Both are pinned by hand, from what you checked yourself, never from the repository: that is what
lets the host refuse a file the repository's own trust files were changed to accept.

```sh
sudo mkdir -p /etc/mintmark
sudo mintmark trust add --server https://mint.example.com --out /etc/mintmark/allowed_signers \
  --fingerprint SHA256:<from signing-key show>
sudo mintmark trust add-operator --out /etc/mintmark/operator_signers "<your operator public key line>"
```

`trust add` fetches the minter's key and refuses it unless the fingerprint matches; run it without
`--fingerprint` on a terminal to see it and answer `y`. A minter on a private CA needs `--ca-file`
(or `MINTMARK_CA_FILE`); one on plain HTTP on a trusted LAN needs `--allow-http`, and is warned
of. `trust add-operator` shows the key's fingerprint and asks: compare it with
`ssh-keygen -lf <your key>.pub` on your workstation.

**If the host cannot reach the minter** (a good sign: hosts never need to), make both files on
your workstation with the same two commands, giving `--out` paths in an empty folder there. Check both
fingerprints, copy the files over, and install them:

```sh
sudo install -d -m 0755 /etc/mintmark
sudo install -m 0644 allowed_signers operator_signers /etc/mintmark/
```

## 4. Start the ledger

The host ledger remembers what the host deployed, which is what stops a never-rotate secret
changing, or an old value coming back, without your approval. Start it once, by hand:

```sh
sudo install -d -m 0700 -o deploy /var/lib/mintmark
sudo -u deploy mintmark ledger init
```

It is a step of its own, never part of the deploy command, on purpose: a ledger that goes missing later must stop the
deploy, not start again silently, since an empty one accepts whatever the repository holds. Back up
`/var/lib/mintmark` with the host's other state; if it is lost,
[Rebuilding a host](../operator-guide.md#rebuilding-a-host) restores it.

Then the first render. The app's secrets must already be merged and pulled:

```sh
sudo install -d -o deploy /srv/myapp        # the app's folder, where its .env goes
cd /srv/infra
sudo -u deploy env SOPS_AGE_KEY_FILE=/etc/age/host.key \
  mintmark render --dir hosts/app-host-01 --service myapp --out /srv/myapp/.env
```

## 5. Deploy with render

Every deploy is then:

```sh
git pull --ff-only
mintmark render --dir hosts/app-host-01 --service myapp --out /srv/myapp/.env
docker compose -f hosts/app-host-01/myapp/compose.yaml --project-directory /srv/myapp up -d
```

stopping at the first failure (`set -e` in a script). The compose file comes from the checkout, so
a merged change to it deploys; the `.env` stays outside the checkout, in the app's folder. [Deploying with
render](../operator-guide.md#deploying-with-render) has the rules for `--out`, `--service` and the
compose file.

### With Komodo

`render` runs as each stack's pre-deploy command, inside the Periphery container, so everything
it needs goes into that container. Two layouts work. The steps below show the first; the second
differs only where step 4 says:

- **One stack per app**, its compose file in the app's own folder below the host's folder
  (`hosts/app-host-01/myapp/compose.yaml`, run directory `hosts/app-host-01/myapp`). Each app gets
  only its own secrets.
- **One stack per host**, one compose file for everything on it
  (`hosts/app-host-01/compose.yaml`, run directory `hosts/app-host-01`). Simpler, with every secret of the
  host in one `.env`.

1. **On the host,** as root: `mintmark` and `sops` in `/opt/mintmark/bin` (step 1), the keys
   pinned into `/etc/mintmark` (step 3, running `/opt/mintmark/bin/mintmark`), and the ledger's
   folder made with `sudo install -d -m 0700 /var/lib/mintmark` (Periphery runs as root; add
   `-o` with its user if you changed that).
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

   **For one stack per host** instead: pre-deploy command `mintmark render --dir . --out .env`; no
   additional env file, since Compose reads `.env` itself; the stack's Environment left **empty**, or
   Komodo writes its own `.env` over it; and config files `secrets/mintmark.index` and `.env.sops`.
5. **Start the ledger**, once per host: `docker exec <periphery container> mintmark ledger init`.
6. **Rehearse the first render** before a deploy depends on it. Press **Pull** on the stack, so Komodo
   clones the repository without deploying. Then render by hand in the run directory (by default
   `/etc/komodo/stacks/<stack name>/<run directory>`) to a spare file that `.gitignore` covers:

   ```sh
   docker exec -w /etc/komodo/stacks/myapp/hosts/app-host-01/myapp <periphery container> \
     mintmark render --dir .. --service myapp --out rehearsal.mintmark-tmp-1
   ```

   If the app already runs from an `.env` made another way, check that both give the same
   configuration. The two checksums must match, and neither command shows a value:

   ```sh
   docker compose --env-file <the .env in use> config | sha256sum
   docker compose --env-file rehearsal.mintmark-tmp-1 config | sha256sum
   ```

   Delete the spare file, which holds every value in plain text, then deploy. Later `render` and
   `ledger` commands run the same way:
   `docker exec -it -w <that folder> <periphery container> mintmark <command> ... --dir ..`.

## Check it works

The first render prints each secret as `new` and writes the `.env` with mode `0600`, and
`mintmark ledger show` lists them. A second render, with nothing changed, prints each as
`unchanged`.

## Where to go next

- Files to copy (a Komodo stack, a plain deploy script, `.gitignore`):
  [integration examples](../../examples/integration/README.md).
- A deploy stopped: [A deploy was refused](../operator-guide.md#a-deploy-was-refused).
- A host is replaced or its disk lost: [Rebuilding a host](../operator-guide.md#rebuilding-a-host).
- Every flag of `render` and the ledger: [render](../reference/render.md).
- Anything else: [If this happens](../operator-guide.md#if-this-happens).
