---
name: mintmark
description: Add, rotate or check secrets for an app in a GitOps repository that uses Mintmark (SOPS-encrypted secret files with .mint receipts), without ever seeing a secret value. Use when a task needs a new secret, a session key, an encryption key or an internal password for a service, or when mintmark mint, verify or a mintmark.index conflict comes up.
---

# Minting secrets with Mintmark

Mintmark lets you give an app the random secrets it needs without seeing any of them. You ask
the minter, by name and type, and it generates each value, encrypts it to the deploy host's keys,
signs a receipt and returns only ciphertext. You commit what it returns. CI checks every receipt,
and the deploy host decrypts. You never hold a value or a key that could open one.

## When to use it, and when not

Use it for **random secrets no person needs to know**: session or JWT signing keys, encryption
keys, internal passwords between services, API keys the app itself checks.

Do not use it for:

- a token or key **issued by someone else** (a vendor's API key, an SMTP password, an OAuth
  client secret): a person adds those by hand. Map the variable in the compose file with the
  `:?` form anyway, and list each one in the pull request for the operator to fill in;
- a password **a person must know or type** (an admin login): same;
- anything that is not secret (a hostname, a port, a feature flag): that goes in the compose file
  in plain text.

## What you need

`mintmark` on your `PATH`, `MINTMARK_URL` and a token set by the platform (never ask for them,
print them or put them in a file), and a checkout of the repository. Check with:

```sh
mintmark mint --list-hosts      # the hosts this token may mint for, and where their files go
mintmark mint --list-types      # the types and sizes
```

## Choosing the secrets

1. **Read the app's documentation** for every secret it needs: the environment variable name
   it reads, and what the value is (a key of how many bytes, hex or base64, a password of what
   length). Note any it generates itself on first start, and whether a value must stay the same
   for the app's stored data to stay readable.
2. **Name each one with the service's prefix:** the service name in upper case, hyphens as
   underscores, then `_`: service `my-app` gets `MY_APP_SECRET_KEY`, never `SECRET_KEY`. The
   minter refuses a name without it.
3. **Pick a type** the app accepts:
   - `hex:SIZE` or `base64:SIZE` (or `base64url`): SIZE random bytes, 16 to 128 (default 32);
   - `alphanumeric:LENGTH`: letters and digits, 16 to 128 characters, for apps that reject
     symbols;
   - `uuid`.
   Use the size the app's documentation asks for. If it says "a 64-character hex string", that is
   `hex:32` (32 bytes).
4. **Decide `rotation` for each secret, one by one:**
   - `forbidden` for anything that **encrypts stored data** (a database or file encryption key)
     or **signs something already handed out** that must keep verifying (licence keys, long-lived
     signed links). Changing it loses data or breaks what was issued.
   - `allowed` for session keys, cookie secrets and internal passwords that can be reset: a
     rotation logs people out or needs a restart, nothing worse.
   - A password a service **stores on its first start** (a database's initial password) cannot
     be changed by minting a new one: the service keeps the old one. Make it `forbidden`.
   - **When unsure, `forbidden`.** That mistake costs a review later; the other one costs data.

## Minting

```sh
mintmark mint --host app-host-01 --service myapp \
  --secret MYAPP_DATA_KEY:hex:32 --secret MYAPP_JWT_SECRET:base64 \
  --rotation MYAPP_DATA_KEY=forbidden --rotation MYAPP_JWT_SECRET=allowed --dry-run
```

Run it with `--dry-run` first, then without. It writes each secret file and its `.mint` receipt
where the policy says, updates the folder's `mintmark.index`, and checks every receipt's signature
before writing anything. Record what each secret is for with `--comment NAME=text` (which app
variable it feeds, and why its rotation): reviewers read it in the receipt.

**How the values reach the app:** on deploy, the host's `mintmark render` writes every minted
name into the `.env` Docker Compose reads. Your part is only the mapping, in the service's
compose entry, from the minted name to the name the app reads. Never write a `render` command, a
`.env` or a value yourself.

```yaml
services:
  myapp:
    environment:
      APP_SECRET_KEY: ${MYAPP_JWT_SECRET:?minted by Mintmark}   # the app's name left, the minted one right
      APP_DATA_KEY: ${MYAPP_DATA_KEY:?minted by Mintmark}
```

Always use the `:?` form: if the secret is missing from the rendered `.env`, Compose then refuses
to start the app instead of starting it with an empty key. One minted secret may feed several
variables, for example a database password that both the app and the database container read:
map it in both services.

Then check it the way CI will, and open a pull request:

```sh
mintmark verify --base origin/main --repository <owner/name>   # the repository: line of .mintmark/policy.yaml
git add -A && git commit -m "myapp: mint its secrets"
```

Plain `mintmark verify` skips the rotation check, so always give `--base`.

## The rules

- **Mint with `mintmark mint`, never by calling the minter's API yourself.** The command checks
  the receipts, writes the files where they belong and updates the index; a direct call skips all
  of that, and CI then refuses what you commit.
- **Commit every file exactly as written:** the secret file, its `.mint` receipt and the
  `mintmark.index`. Never reformat, rename or move one.
- **Never try to decrypt** a secret file, and never ask for a key that could. You do not need
  one, and trying is a sign you are off track.
- **Never edit or create a secret file by hand**, and never write a value into a compose file,
  a `.env` or a commit. Every value comes from the minter.
- **Run `mintmark verify` before pushing.** CI runs it too, against the base branch's keys.
- **Adding a secret to an existing service** is a new mint of that one name alone. Never
  `--replace` the others: `--replace` gives a secret a new value.
- **Rotating** an `allowed` secret is `--replace` on that name alone, and only when asked. A
  `forbidden` one cannot be rotated by you: tell the operator, who approves it with `mintmark
  accept`.
- **A merge conflict in `mintmark.index`** is resolved by running `mintmark index` (which
  rewrites every index from the secret files) once the secret files themselves are resolved,
  never by editing it. Commit what it writes.

## When something fails

`mintmark mint` exits with a code and prints a hint; follow the hint.

| Exit | Meaning | What to do |
|---|---|---|
| 1 | The minter refused | `400`: fix the field it names (see `--list-types`). `401`: the token is missing or invalid: tell the operator. `403 host_not_permitted`: this token may not mint for that host: check `--list-hosts`, then tell the operator. `429`: wait a minute. `503 not_ready`: tell the operator. |
| 2 | Invalid input, nothing sent | Fix the flag it names. A file already exists: the secret is minted already; use it, or `--replace` only if you were asked to rotate it. "already exists ... (moved there)": the name belongs to a secret that moved; mint a new name with the service's prefix and map it in compose. |
| 3 | The answer failed a check, nothing written | Do not retry in a loop. Tell the operator: the minter may be out of date, or something changed its answer. |
| 4 | Could not reach the minter | Check `MINTMARK_URL` is set; tell the operator if it still fails. |
| 5 | Files written, run not finished | Run `mintmark index`, then `mintmark verify`. Commit only if verify passes; otherwise tell the operator, with the files it listed. |

If **CI's `verify` fails**, read its message: it names the file, why, and the runbook for the
operator. A `rotation` failure on a forbidden secret, or a `trust-files` failure, needs the
operator: say so in the pull request, and do not try to work around it.

## Reference

- Every flag and exit code: <https://github.com/StudlySpud/mintmark/blob/main/docs/reference/mint-client.md>.
- How it works: <https://github.com/StudlySpud/mintmark/blob/main/docs/how-it-works.md>.
- Until those are public, `mintmark mint --help` and `mintmark verify --help` give the same flags.
