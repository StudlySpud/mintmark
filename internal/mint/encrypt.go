package mint

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/stores/dotenv"

	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/recipient"
)

// SopsVersion is the SOPS module version the minter is built with, written as sops_version.
// SOPS's own version package would bring a command-line library with it; TestMint_N12_SopsVersion
// checks this constant against go.mod, and the compatibility tests check the whole metadata
// against what the pinned sops command line writes.
const SopsVersion = "3.13.3"

// Recipients returns the age recipients a file for host at path is encrypted to: the host's
// inline list, or for a sops_config host the recipients of the .sops.yaml rule SOPS itself
// would use for path (F5, F28). They come only from the loaded, signed trust, never from a
// request (invariant 6). Each is parsed again and must be of a kind the policy allows (F29,
// F66), so a rule that slipped past the checks can never encrypt to fewer keys than it lists.
func Recipients(l *policy.Loaded, host, path string) ([]string, error) {
	h := l.Policy.Host(host)
	if h == nil {
		return nil, errors.New("host not in the policy")
	}
	var rs []string
	if h.SopsConfig {
		var err error
		if rs, err = l.Rules.RecipientsFor(path); err != nil {
			return nil, err
		}
	} else {
		for _, r := range h.Inline {
			rs = append(rs, r.Value)
		}
	}
	if len(rs) == 0 {
		return nil, errors.New("no recipients")
	}
	for i, r := range rs {
		kind, err := recipient.Parse(r)
		if err != nil {
			return nil, fmt.Errorf("recipient %d: %v", i+1, err)
		}
		if kind == recipient.Classic && !l.Policy.AllowClassic {
			return nil, fmt.Errorf("recipient %d is a classic X25519 key, which the policy does not allow (F66)", i+1)
		}
	}
	return rs, nil
}

// Encrypt renders the one-line dotenv file name=value and encrypts it to recipients with SOPS's
// own packages, as decision record 0001 and research R1 describe: the same output `sops encrypt
// --input-type dotenv` writes. Only the recipients' key group, the version and the default
// unencrypted suffix are set; no partial-encryption rule of .sops.yaml applies (F5). The
// plaintext buffer and the data key are overwritten before it returns (F8); SOPS's own copies
// of the value are Go strings, which cannot be. An error never holds the value.
func Encrypt(name, value string, recipients []string) ([]byte, error) {
	plain := make([]byte, 0, len(name)+len(value)+2)
	plain = append(append(append(append(plain, name...), '='), value...), '\n')
	defer wipe(plain)

	store := dotenv.NewStore(&config.DotenvStoreConfig{})
	branches, err := store.LoadPlainFile(plain)
	if err != nil {
		return nil, errors.New("rendering the file failed")
	}
	keys, err := sopsage.MasterKeysFromRecipients(strings.Join(recipients, ","))
	if err != nil {
		return nil, errors.New("parsing the recipients failed")
	}
	var group sops.KeyGroup
	for _, k := range keys {
		group = append(group, k)
	}
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:         []sops.KeyGroup{group},
			Version:           SopsVersion,
			UnencryptedSuffix: sops.DefaultUnencryptedSuffix,
		},
	}
	dataKey := make([]byte, 32)
	defer wipe(dataKey)
	if _, err := rand.Read(dataKey); err != nil {
		return nil, errors.New("no randomness for the data key")
	}
	if errs := tree.Metadata.UpdateMasterKeys(dataKey); len(errs) > 0 {
		return nil, fmt.Errorf("encrypting the data key to %d recipients failed", len(recipients))
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		return nil, errors.New("encrypting the file failed")
	}
	tree.Metadata.LastModified = time.Now().UTC()
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dataKey, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		return nil, errors.New("encrypting the MAC failed")
	}
	out, err := store.EmitEncryptedFile(tree)
	if err != nil {
		return nil, errors.New("writing the encrypted file failed")
	}
	return out, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
