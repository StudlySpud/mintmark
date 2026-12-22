# Installing Mintmark on your workstation

Your workstation is where you, the operator, sign the policy, seal hand-written secrets and
approve deliberate changes, and where anyone can run `mintmark verify` on a checkout. This
guide installs the `mintmark` binary, checks that it is the real release, and installs the two
tools it runs. It takes about ten minutes.

Mintmark runs on Linux and macOS, on amd64 and arm64. On Windows, use the Linux binary under WSL.

## 1. Download the release

Pick the release on the repository's *Releases* page and set it once:

```sh
VERSION=0.1.4                 # the release, without the v
OS=linux                      # or darwin for macOS
ARCH=amd64                    # or arm64 (Apple silicon, Raspberry Pi and other ARM machines)
```

While the Mintmark repository is private, downloading needs a GitHub account or token that can
read it. The GitHub CLI handles that: sign in once with `gh auth login`, or set `GH_TOKEN` to a
read-only token the maintainer gave you.

```sh
mkdir mintmark-download && cd mintmark-download
gh release download "v$VERSION" --repo StudlySpud/mintmark \
  -p "mintmark_${VERSION}_${OS}_${ARCH}.tar.gz" -p checksums.txt -p checksums.txt.sigstore.json
```

Expected: three files in the folder. (Once the repository is public, a browser or `curl -fLO` on
each file's link works too.)

## 2. Check it is the real release

Two checks, and both must pass. The first proves `checksums.txt` was signed by Mintmark's own
release workflow, for exactly this version; the second proves the archive matches it. You need
[cosign](https://github.com/sigstore/cosign) v3 or later (`brew install cosign` on macOS, or its
release page).

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/StudlySpud/mintmark/.github/workflows/release.yml@refs/tags/v$VERSION"
sha256sum --check --ignore-missing checksums.txt   # on macOS: shasum -a 256 --check --ignore-missing checksums.txt
```

Expected: `Verified OK`, then `mintmark_..._.tar.gz: OK`. If either fails, stop: do not run the
file. Delete the folder and download again; if it still fails, report it as
[SECURITY.md](../../SECURITY.md) says.

The checksum alone only proves the archive matches a list that came from the same place. The
signature is what ties both to Mintmark's release workflow, so skip it only if you cannot install
cosign, and know what you gave up.

## 3. Install it

```sh
tar -xzf "mintmark_${VERSION}_${OS}_${ARCH}.tar.gz"
sudo install -m 0755 mintmark /usr/local/bin/mintmark
```

Without root, install it into a folder of your own on `PATH` instead:
`install -m 0755 mintmark ~/.local/bin/mintmark`.

On Debian or Ubuntu, or Fedora and other RPM systems, the release also has packages. Download the
package with `gh release download` as above (`-p "mintmark_${VERSION}_${ARCH}.deb"`, or for RPM
`-p "mintmark-${VERSION}-1.x86_64.rpm"` or `.aarch64.rpm`), check it the same way, then
`sudo apt install ./<file>.deb` or `sudo dnf install ./<file>.rpm`.

## 4. Install the tools it runs

Mintmark never opens a key itself: it runs `sops` to decrypt and re-encrypt, `ssh-keygen` to
sign, and `git` to read history. You need:

- **`sops` 3.13.3** and **`age` 1.4.0** (for `age-keygen`). On Linux, the archive you just checked
  holds `install-tools.sh`, which downloads both and checks each against the checksum it pins:

  ```sh
  ./install-tools.sh --user-tools          # into ~/.local/bin; as root, /usr/local/bin
  ```

  On macOS, `brew install sops age`.
- **`ssh-keygen`** (OpenSSH) and **`git`**, from your system's packages. macOS has both.

## 5. Check it works

```sh
mintmark version
sops --version --disable-version-check
```

Expected: `mintmark v0.1.4` (your version), with the commit and build date it was built from,
then `sops 3.13.3`. Then, in any checkout of a repository that uses Mintmark, `mintmark verify`
checks its secret files and needs no key at all.

## If you are the operator: make your operator key

The operator key signs the policy, `.sops.yaml`, seals and approvals. It is an SSH key, and
Mintmark never reads it: `ssh-keygen` uses it, from its file, your `ssh-agent` or a security key.
A security key is best, because every signature then needs a touch and the key cannot be copied:

```sh
ssh-keygen -t ed25519-sk -f ~/.ssh/mintmark-operator     # or -t ecdsa-sk, or plain -t ed25519
export MINTMARK_OPERATOR_KEY=~/.ssh/mintmark-operator      # or pass --key to each command
```

It is never the minter's signing key: Mintmark refuses a key listed as both.

To re-key, move or edit secret files you also need an age identity that can decrypt them, one of
the policy's operator recipients. Make it with `age-keygen -o <file>` (age 1.4 makes a
post-quantum key, as every recipient is by default) and keep it as safe as any key that can open
every secret. Point `SOPS_AGE_KEY_FILE` at it, and `sops` finds it itself.

Your operator key is trusted in three places: the repository, the minter and each deploy host.
[First setup](../operator-guide.md#first-setup) puts it in all three.

### Keep agents away from your keys

Anything that runs as you can use your keys, and an AI agent on your workstation is no exception.
With your operator key it can sign seals and approvals: the signatures are valid, so CI passes
them and only your review of the pull request stands in the way. With your age identity it can
decrypt every secret. Two habits close that gap:

- **Make each signature need you.** Use a security key (`ed25519-sk`), so every signature needs a
  touch, or give the key a passphrase and load it with `ssh-add -c`, so `ssh-agent` asks you to
  confirm each use.
- **Run agents apart from your keys.** Run a local agent in a container, a dev container or as
  another user, with no access to the operator key, your `ssh-agent` socket or your age identity.
  A cloud agent with only a minting token never has them.

## Where to go next

- New to Mintmark? [Getting started](../getting-started.md) walks the whole loop on a local test
  kit, then on one real host.
- Adopting it in your repository: [First setup](../operator-guide.md#first-setup).
- The other places it runs: [CI](ci.md), [the minter](minter.md), [deploy hosts](deploy-host.md)
  and [agents](agent.md).
- Catch a bad secret file before you commit it: the
  [pre-commit hook](../../examples/integration/pre-commit) runs `mintmark verify --staged`.
- Every command and its flags: [the command reference](../reference/README.md).
- Something went wrong: [If this happens](../operator-guide.md#if-this-happens).
