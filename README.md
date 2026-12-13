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
milestones (section 14) are the build order. Built so far (milestone 2): the `mintmark/v1`
receipt format and **`mintmark verify`**, which checks a repository's minted files in CI. The
minter itself, operator signatures, seals and `mintmark render` come in later milestones. The
exact formats and commands as built are in [docs/reference/](docs/reference/README.md).

## Checking a repository with `mintmark verify`

`mintmark verify` checks every SOPS-encrypted file in a repository against its signed receipt. It
never decrypts, needs no private key and makes no network connection. There are no releases
yet; build it with Go from a checkout: `go build -o mintmark ./cmd/mintmark`.

The repository needs two trust files, both reviewed by the operator (`CODEOWNERS`):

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

### In CI

Run it on every pull request with `--base`, so that trust files are read from the branch being
merged into, never from the change itself, and so that a secret marked `rotation: forbidden`
cannot be given a new value. It needs the base branch's history:

```yaml
- uses: actions/checkout@<commit> # pin by commit
  with:
    fetch-depth: 0 # verify --base reads the base branch
- run: mintmark verify --base "origin/${{ github.base_ref }}"
```

It prints which secrets the change adds, rotates, re-keys, moves or deletes, and exits 0
(verified), 1 (a check failed, with the reason) or 2 (could not run, such as a shallow clone).
A change to `.sops.yaml` or anything under `.mintmark/` always fails, for the operator to review
and merge deliberately: make such changes in a pull request of their own. `--json` gives the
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
extension, so tell it: `sops decrypt --input-type dotenv FILE`, and the same for
`sops updatekeys`. Re-keying with `sops updatekeys` keeps every receipt valid, because a
receipt covers a file's values, not its recipients.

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
