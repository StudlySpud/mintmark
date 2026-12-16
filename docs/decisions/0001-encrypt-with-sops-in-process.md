# 0001: Encrypt with SOPS in-process, as a library

- **Status:** accepted, 2026-12-03
- **Settles:** open question 1 in the [product spec](../history/product-spec-v1.md) (section 12)
- **Evidence:** milestone 1, a throwaway spike (section 14). Measured with Go 1.27.4, SOPS 3.13.3
  and age 1.4.0 on linux/amd64; sizes and counts will drift with versions.

## Question

The minter's last step turns freshly generated secrets into a SOPS-encrypted dotenv file that a
host decrypts with the ordinary `sops` command line. SOPS's Go packages are mostly used to
decrypt. Can the minter encrypt with them in-process, to age recipients, and produce a file that
`sops` decrypts, with LF line endings? Or must it run the `sops` binary?

## What the spike showed

A Go program encrypted a three-variable dotenv file to two age recipients, using SOPS's library
packages and not the command line's own code. Then the `sops` command line decrypted it, once
with each recipient's key:

- decrypted output was byte-identical to the input, for both keys;
- the file had LF line endings only and ended with a newline;
- every value was `ENC[AES256_GCM,...]` and no plaintext appeared;
- the `sops_*` metadata lines matched, field for field, what `sops encrypt --age` writes for the
  same input.

The same code compiles unchanged against SOPS 3.9.4, 3.10.2, 3.11.0, 3.12.2 and 3.13.3. It does
not compile against 3.8.1, where `dotenv.NewStore` and `config.DotenvStoreConfig` did not yet
exist.

## Decision

The minter encrypts in-process with SOPS's packages, at a pinned version.

## Consequences

- **Binary size.** SOPS is one Go module containing every backend it supports. Every package
  the encryption path needs (the root `sops` package, `aes`, `stores/dotenv`, `config`) imports
  the AWS, Google Cloud and Azure key-management clients, HashiCorp Vault, PGP
  (`ProtonMail/go-crypto`), gRPC and a Postgres driver. Only `sops/v3/age` and
  `sops/v3/version` are free of them. The spike linked 1,031 packages from 341 modules into a
  43 MB static binary, none of them called. Accepted.
- **Upgrades need care.** These are SOPS's internal packages, with no compatibility promise.
  SOPS is pinned, upgraded only by the runbook in N10, and guarded by the compatibility tests in
  N12: a minted file must decrypt with the pinned `sops` command line, and carry the same
  metadata fields that version writes.
- **The file states its partial-encryption rule.** SOPS can leave values unencrypted when their
  names end in a suffix, `_unencrypted` by default. When a file names no such rule, `sops`
  assumes the default on reading. The spike first wrote no rule; a variable named
  `MYAPP_X_unencrypted` then failed to decrypt (`MAC mismatch`), because writer and reader
  disagreed. The minter writes `sops_unencrypted_suffix=_unencrypted`, as the command line does.
  The variable-name rule (spec section 5.2) means no minted name ends in it, and
  `mintmark verify` rejects any unencrypted value.
- **SOPS's audit feature runs at start-up.** The root `sops` package has an `init()` that reads
  `/etc/sops/audit.yaml` and, if present, connects to the Postgres database it names and records
  each encrypted file's name (never values). It exits the process if the database is
  unreachable, and panics if the file does not parse. It runs before any of the minter's code.
  Audit integrations are out of scope for v1 (spec section 10); the minter exits if the file
  exists (section 6.3), and its image contains none.
- **`.sops.yaml` rules** can be matched with SOPS's own `config.LoadCreationRuleForFile`, exactly
  as `sops` matches them (F28). It returns the rule's key groups and its partial-encryption
  settings; the minter uses the key groups and ignores the rest (F5).
  *Revisited for milestone 4 (issue #10), and kept:* `stores/dotenv`, which the minter needs
  to encrypt, imports `config` itself, so a matcher of our own would save neither size nor
  dependencies, and would be a second reading of `.sops.yaml` that could differ from `sops`.
- **Plaintext in memory can only partly be wiped.** SOPS copies each value into a Go string,
  and Go strings cannot be overwritten. The minter can wipe only its own buffers and the data
  key (F8). So the minter disables its own crash dumps (N8), and the README advises against
  unencrypted swap on its host (N25).

## Options rejected

- **Running the `sops` binary from inside the minter.** No lighter: the `sops` binary is 52 MB
  and contains the same code. It adds a process boundary, a second version to keep in step, and
  a binary in the image.
- **Writing a SOPS-format encryptor of our own** with `filippo.io/age` and Go's standard
  library. It would avoid the dependency weight. But the project would own encryption-format
  code, and would no longer receive SOPS's security fixes.

## The recipe

The encryption path, as the spike ran it. It follows what `sops encrypt` does
(`cmd/sops/encrypt.go` and `common.EncryptTree` in SOPS 3.13.3), without importing the command
line's own code. It is a starting point for the minting milestone, not production code: it does not wipe
buffers, check recipient types or load `.sops.yaml`.

```go
import (
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/stores/dotenv"
	"github.com/getsops/sops/v3/version"
)

// encrypt turns plaintext dotenv into a SOPS-encrypted dotenv file for the given age recipients.
func encrypt(plain []byte, recipients []string) ([]byte, error) {
	store := dotenv.NewStore(&config.DotenvStoreConfig{})

	branches, err := store.LoadPlainFile(plain)
	if err != nil {
		return nil, fmt.Errorf("load plain dotenv: %w", err)
	}

	ageKeys, err := sopsage.MasterKeysFromRecipients(strings.Join(recipients, ","))
	if err != nil {
		return nil, fmt.Errorf("age recipients: %w", err)
	}
	var group sops.KeyGroup
	for _, k := range ageKeys {
		group = append(group, k)
	}

	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups: []sops.KeyGroup{group},
			Version:   version.Version,
			// Stated explicitly, as the command line does: sops assumes it on read anyway.
			UnencryptedSuffix: sops.DefaultUnencryptedSuffix,
		},
	}

	// A fresh 256-bit data key, encrypted to every recipient. UpdateMasterKeys calls each
	// master key's Encrypt directly: no key service, no gRPC.
	dataKey := make([]byte, 32)
	if _, err := rand.Read(dataKey); err != nil {
		return nil, err
	}
	if errs := tree.Metadata.UpdateMasterKeys(dataKey); len(errs) > 0 {
		return nil, fmt.Errorf("encrypt data key: %v", errs)
	}

	// Encrypt every value, then the MAC, with the last-modified time as additional data.
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		return nil, fmt.Errorf("encrypt tree: %w", err)
	}
	tree.Metadata.LastModified = time.Now().UTC()
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dataKey,
		tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		return nil, fmt.Errorf("encrypt MAC: %w", err)
	}

	return store.EmitEncryptedFile(tree)
}
```
