# Running the minter

The minter is `mintmark serve`: the service agents call to mint secrets. It generates each value,
encrypts it to the host's public keys and signs a receipt, and it holds no key that can decrypt
anything. Run one per environment, in its container, reachable only by the agents that mint and
by you. This guide takes it from the published image to a running, ready minter.

## 1. Get the image and check it

The image is `ghcr.io/studlyspud/mintmark:vX.Y.Z`, for amd64 and arm64. There is no `latest`
tag: name the exact version, and change it on purpose.

```sh
docker pull ghcr.io/studlyspud/mintmark:vX.Y.Z
```

Then check the image was built and signed by Mintmark's release workflow for that version, with
[cosign](https://github.com/sigstore/cosign) v3 or later (`cosign version` says which you have):

```sh
cosign verify ghcr.io/studlyspud/mintmark:vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/StudlySpud/mintmark/.github/workflows/release.yml@refs/tags/vX.Y.Z
```

Expected: a JSON list of the verified signatures, and exit 0. **"no signatures found"** most often
means cosign 2.x, which some Linux distributions still package and which does not look for this kind of signature:
install v3, or add `--new-bundle-format` to 2.6. Anything else: stop and do not run it. [Releasing](../releasing.md#checking-a-release) also shows how to check the image's SBOM.

## 2. Prepare its host

It helps to know which key does what. Three kinds are involved, and the minter holds only the last:

| Key | What it does | Who holds it |
|---|---|---|
| age keys | open secret files | each deploy host, and you |
| your operator key (SSH) | approves: signs the policy, `.sops.yaml` and seals | you |
| the minter's signing key | signs a receipt for each secret it makes | the minter, which makes it at first start |

The minter never needs a deploy host's private key. It learns each host's age **public** key from
your signed `.sops.yaml`, through the hosts listed in the policy, and encrypts to those.

The minter needs three folders on its host. The paths here are examples:

- **`/srv/mintmark/config/`**, holding `mintmark.yaml` (below), and the TLS pair if it serves
  HTTPS itself. Mounted read-only. The file holds no secret, so it can live in your repository
  and be mounted from a checkout instead: then there is nothing to copy here.
- **`/srv/mintmark/repo/`**, a checkout of your repository, from which it reads the signed policy
  and `.sops.yaml`. Mounted read-only. Keep it current with a `git pull` after each merge that
  changes them ([Updating the minter after a re-key](../operator-guide.md#updating-the-minter-after-a-re-key)).
  The minter can read everything in it, which by design is ciphertext and public files: keep it
  clean, with no rendered `.env` or other plaintext in it. It reads only `.mintmark/`, `.sops.yaml`
  and `.sops.yaml.sig`; see [Deploying it from Git](#deploying-it-from-git) to use a deploy tool's
  checkout.
- **A data volume** at `/data`: the token store, the trusted operator keys, the minter's own
  signing key and the audit record. Back it up (step 5). The entry below uses a named volume,
  which needs no preparation. To use a folder on the host instead, make it first, owned by the
  minter's user, or the minter refuses to start:
  `sudo install -d -o 65532 -g 65532 -m 0700 /srv/mintmark/data`.

**Mount folders, not single files,** for anything that changes while the minter runs. Git,
editors and certificate renewers replace a file with a new one, and under a single-file mount the
container keeps seeing the old one, so a reload never sees the change.

**The host itself.** For the instant between making a value and encrypting it, the minter holds
it in memory. It overwrites what it can, but Go and SOPS keep copies it cannot reach, so the
protection is that nothing can read its memory or write it to disk:

- **Crash dumps** are off: the minter turns them off itself and makes itself non-dumpable, so
  other processes, even of the same user, cannot read its memory. Keep `ulimits: { core: 0 }`
  anyway.
- **Swap** is off for the container: a memory limit with an equal memory-plus-swap limit, as in
  the entry below. 256 MB is ample (it idles at about 50 MB). Some hosts ignore the swap limit
  silently, so check once after the first start (step 4).
- **Root on the host can still read the minter's memory.** Treat the host like any machine that
  holds credentials: few administrators, kept updated, nothing untrusted running on it.

## 3. Configure it

`/srv/mintmark/config/mintmark.yaml`:

```yaml
name: mint-01                  # the name its receipts carry; lower case, digits, . and -
repository: acme/infra         # the repository whose signed policy it serves, as the policy says
listen: ":8080"
```

That is all it needs to start. HTTPS is [step 6](#6-reach-it-over-https); every other key
(`trusted_proxies`, `limits`, `log`, `signing_key_file`, `signing_key_type`) is in
[the configuration reference](../reference/mintmark-config.md).

## 4. Start it

The hardened compose entry:

```yaml
services:
  mintmark:
    image: ghcr.io/studlyspud/mintmark:vX.Y.Z
    container_name: mintmark
    command: ["serve", "--policy", "/repo/.mintmark/policy.yaml"]
    restart: unless-stopped
    read_only: true
    user: "65532:65532"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    ulimits: { core: 0 }               # no crash dumps
    mem_limit: 256m
    memswap_limit: 256m                # equal to mem_limit: no swap
    tmpfs:
      - /tmp:size=16m,mode=1777,noexec,nosuid,nodev
    ports:
      - "127.0.0.1:8787:8080"          # host port 8787; or a private network shared with your reverse proxy
    volumes:
      - /srv/mintmark/config:/config:ro
      - /srv/mintmark/repo:/repo:ro
      - data:/data
volumes:
  data:
```

The image's health check runs `mintmark healthcheck`, so Docker (and Komodo) show the container
**unhealthy until the minter is ready**. On first start it generates its signing key and stays
not ready until it trusts an operator key. `docker logs mintmark` says why.

```sh
docker compose up -d
docker exec mintmark cat /sys/fs/cgroup/memory.swap.max
```

The second command must print `0`, and `docker info` must not warn "No swap limit support". If
either fails, the kernel ignores the swap limit (older hosts need `swapaccount=1` on the kernel
command line): turn swap off on the host instead.

## 5. Trust your key, pin its key, back it up

These are steps 6, 7 and 11 of [First setup](../operator-guide.md#first-setup), in short. `YOURNAME`
is the name you gave your key in the repository, in lower case:

```sh
docker exec mintmark mintmark operator-key add --name YOURNAME "<your operator public key line>"
docker kill --signal HUP mintmark         # load now; the log says "ready"
docker exec mintmark mintmark signing-key show
```

`signing-key show` prints the minter's `allowed_signers` line and fingerprint. The line goes into
your repository's `.mintmark/allowed_signers`, so CI can check its receipts; each deploy host pins
the same key ([deploy hosts](deploy-host.md)).

Back up `/data` now, and again after every token you issue or revoke. A lost token store cannot
be rebuilt. The backup holds the minter's **private signing key**: whoever reads it can sign
receipts as the minter, so encrypt it and keep it as private as the minter itself.

### Deploying it from Git

If a deploy tool (Komodo, say) starts the minter from your repository, the same steps fall either
side of the first deploy:

1. **Before it:** merge the signed trust files (First setup, steps 1 to 3), and make the data
   folder if you use one. Put `mintmark.yaml` in the repository.
2. **Mount from the tool's own checkout,** relative to the compose file, in place of
   `/srv/mintmark/config` and `/srv/mintmark/repo`:

   ```yaml
   volumes:
     - ./config/mintmark:/config:ro
     - ../../.mintmark:/repo/.mintmark:ro
     - ../../.sops.yaml:/repo/.sops.yaml:ro
     - ../../.sops.yaml.sig:/repo/.sops.yaml.sig:ro
   ```

   The last two are single files, which a running container does not see replaced, so have the tool
   restart the minter when any of these files changes (in Komodo, list them as config files that
   restart the service).
3. **Deploy.** The container shows **unhealthy**, and a monitor will say so: that is normal until it
   trusts your key.
4. **After it:** the three commands above. It turns healthy, and its `allowed_signers` line goes to
   the repository.

## 6. Reach it over HTTPS

Agents send their token with every request, so the minter must be reached over HTTPS. Two
choices, equally supported.

**Native TLS:** the minter serves HTTPS itself. Put the pair in the configuration folder and name
it in `mintmark.yaml`:

```yaml
tls:
  cert_file: /config/tls/server.crt     # the certificate, then any intermediates
  key_file: /config/tls/server.key      # mode 0600, owned by the minter's user (65532)
```

It then serves HTTPS only (TLS 1.2 and later), refuses to start with a key others can read, a
pair that does not match or a certificate outside its dates, and loads a renewed pair without a
restart ([Replacing the TLS certificate](../operator-guide.md#replacing-the-tls-certificate)).

**A reverse proxy** (Caddy, Traefik, nginx) holds the certificate and passes plain HTTP to the
minter on a private network. List the proxy's own address in `trusted_proxies`, so the minter
takes the client's address from `X-Forwarded-For`:

```yaml
trusted_proxies: [172.18.0.5/32]        # the proxy's own address: never a whole network
```

List the address, not its network: everything inside a listed range may choose the client
address the minter records and limits by, and a whole Docker network includes its gateway,
which Docker uses for connections to a published port. Give the proxy a fixed address on a
network of its own with the minter (Compose `ipv4_address`). A range wider than /8 (IPv4) or /16
(IPv6) is refused.

**A proxy that uses the host's own network** (`network_mode: host`) has no address on the minter's
network: it connects through the published port, so the minter sees the network's gateway. List the
gateway only when the port is published on `127.0.0.1`, as above. Every process on the host can then
connect the same way and choose the client address that is recorded, though each still needs a token.
Give the network a fixed `subnet`, so the gateway's address does not change.

The minter always serves at `/`. To serve it under a prefix such as `/mintmark/`, have the proxy
strip it:

- Caddy: `handle_path /mintmark/* { reverse_proxy mintmark:8080 }`
- Traefik: a `stripprefix` middleware, `traefik.http.middlewares.mintmark-strip.stripprefix.prefixes=/mintmark`
- nginx: `location /mintmark/ { proxy_pass http://mintmark:8080/; }` (the trailing `/` strips it)

Agents then use `https://<host>/mintmark` as the minter's address.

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
progress. Where it faces an untrusted network, have the reverse proxy limit connections per
client too. Never open the minter's own port to the internet: put a reverse proxy or tunnel in
front.

### Behind a chain of proxies

A common chain from the internet is Cloudflare, then a tunnel (Cloudflare Tunnel or Pangolin),
then a reverse proxy on your own network, then the minter. Three rules make the minter see the
real client address, which its per-address limit and audit lines need:

1. **Only the hop that connects to the minter goes in `trusted_proxies`**: here the on-site
   reverse proxy. The minter takes the rightmost address in `X-Forwarded-For` that is not a
   trusted proxy, so listing the tunnel or Cloudflare's ranges would trust far more than you mean.
2. **Every hop must pass the real client address along.** Cloudflare sends it in
   `CF-Connecting-IP`; have the on-site proxy put it in `X-Forwarded-For`, for example in Caddy,
   for a site reached only through the tunnel:

   ```text
   reverse_proxy mintmark:8080 {
       header_up X-Forwarded-For {http.request.header.CF-Connecting-IP}
   }
   ```

   If `CF-Connecting-IP` is ever missing, that sends an empty `X-Forwarded-For`, which the minter
   refuses with `400`: it fails closed.
3. **The tunnel's public entrance must accept connections only from Cloudflare.** Anyone who
   reaches it another way can set `CF-Connecting-IP` to any address, choose what your audit lines
   record, and lock an agent out by sending wrong tokens with its address. Cloudflare Tunnel
   dials out, so it has no public entrance. Pangolin has public ports 80 and 443: firewall them
   to Cloudflare's published ranges (<https://www.cloudflare.com/ips/>, which change now and
   then), or use Authenticated Origin Pulls, or have its Traefik trust forwarded headers only from
   those ranges.

Keep the on-site reverse proxy even when the tunnel could reach the minter directly: otherwise
the tunnel is the trusted hop and every client looks like Cloudflare. If a hop drops the address,
every request counts as one address, and one agent's failed logins can block every agent: a
`mint` line whose `client` is always the same address says this has happened.

## 7. Watch it

- **Docker and Komodo** show the container's health from `mintmark healthcheck`: healthy while
  the minter is ready. It ignores warnings, with one exception: with native TLS it fails once the
  certificate has expired, or when the minter is not serving the certificate in `cert_file`. So
  when a renewal writes files the minter refuses, it keeps serving the old certificate and agents
  notice nothing, but the container turns unhealthy: that is the alert. Restarting does not help;
  fix the files, and the next check clears it.
- **An HTTP monitor** such as Gatus, on the minter's LAN address: one check for readiness, one for
  warnings.

  ```yaml
  endpoints:
    - name: mintmark ready
      url: "https://<minter's LAN address>:8787/readyz"
      interval: 1m
      conditions:
        - "[STATUS] == 200"
    - name: mintmark warnings
      url: "https://<minter's LAN address>:8787/readyz"
      interval: 1m
      conditions:
        - "len([BODY].warnings) == 0"
  ```

  Use `http://` when a reverse proxy serves TLS and the minter speaks plain HTTP. With native TLS
  from your own certificate authority, give the monitor that CA.

`/readyz` answers `503` when a check fails, and the log says why. A warning keeps it `200`:

| Warning | Meaning | What to do |
|---|---|---|
| `tls_certificate_expiring` | the certificate expires within 14 days (also logged daily); once it expires, the health check fails | [Replacing the TLS certificate](../operator-guide.md#replacing-the-tls-certificate) |
| `audit_file_large` | `audit.jsonl` is over 100 MB | move it aside, as below |
| `audit_write_failing` | the last write to `audit.jsonl` failed; minting continues, unrecorded | fix the disk space or permissions the `audit_write_failed` log line names, then send a dry-run mint (`"dry_run": true`) to clear it at once |

**The audit record** is two files in `/data`, both JSON lines, never holding a value or a token:

- **`audit.jsonl`**: every request made with a valid token (refused mints too), every token and
  operator-key change, every reload and TLS change. Mintmark never trims it. To archive it, move
  it aside (`docker exec mintmark mv /data/audit.jsonl /data/audit-2026-12.jsonl`, then copy that
  out); the next event starts a new file.
- **`attempts.jsonl`**: refused attempts before a valid token (wrong or revoked tokens, the
  request cap, the address limit), summarised to one line per address per minute in a flood. It
  rotates itself at 10 MiB, keeping five old files.

The same events are on the minter's log. Every field is in
[the audit reference](../reference/audit-log.md).

## Check it works

```sh
docker ps --filter name=mintmark --format '{{.Status}}'
curl -s http://127.0.0.1:8787/readyz
```

Expected: `Up ... (healthy)`, and `/readyz` answers with `"ready": true`, the policy and
`.sops.yaml` it loaded, and no warnings. From your workstation, in the repository,
`mintmark minter-status --server <its address>` says each file is `up to date`.

## Where to go next

- Give an agent a token: [Issuing a token](../operator-guide.md#issuing-a-token), then
  [agents](agent.md).
- Set up a deploy host to receive what it mints: [deploy hosts](deploy-host.md).
- Every configuration key: [mintmark.yaml](../reference/mintmark-config.md); the API:
  [mint API](../reference/mint-api.md); health: [health and status](../reference/health-and-status.md).
- The minter is not ready, or a mint was refused: [If this happens](../operator-guide.md#if-this-happens).
