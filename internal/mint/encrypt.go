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

// ErrNotApproved is a request whose file the minter may not encrypt: its path would get other
// recipients than those the policy check approved for its host, or none. The handler answers it
// with the same 403 as a host the token may not use (F27); the cause goes to the log only.
var ErrNotApproved = errors.New("not the host's approved recipients")

// Recipients returns the age recipients a file for host at path is encrypted to: exactly the set
// the policy check approved for the host (its inline list, or what .sops.yaml gives its sample
// path), and only when .sops.yaml gives path that same set, so that sops, rekey and verify agree
// and a request cannot steer its file to another host's keys by the service or name it chooses
// (F5, F28, phase 6 review H1). They come only from the loaded, signed trust, never from a
// request (invariant 6). Each is parsed again and must be of a kind the policy allows (F29,
// F66), so a rule that slipped past the checks can never encrypt to fewer keys than it lists.
// Every error wraps ErrNotApproved.
func Recipients(l *policy.Loaded, host, path string) ([]string, error) {
	rs, err := policy.PathRecipients(l.Policy, l.Rules, host, path)
	if err == nil && len(rs) == 0 {
		err = errors.New("no recipients")
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotApproved, err)
	}
	for i, r := range rs {
		kind, err := recipient.Parse(r)
		if err != nil {
			return nil, fmt.Errorf("%w: recipient %d: %v", ErrNotApproved, i+1, err)
		}
		if kind == recipient.Classic && !l.Policy.AllowClassic {
			return nil, fmt.Errorf("%w: recipient %d is a classic X25519 key, which the policy does not allow (F66)", ErrNotApproved, i+1)
		}
	}
	return rs, nil
}

// Check finds the recipients of every file req would produce, as Mint will, without generating
// anything: the dry run validates the host's configuration this way (F9), and Mint runs it
// before the first value is made. An error wraps ErrNotApproved and names the secret's index.
func Check(l *policy.Loaded, req *Request) error {
	for i, f := range Plan(l.Policy, req) {
		if _, err := Recipients(l, req.Host, f.Path); err != nil {
			return fmt.Errorf("secrets[%d]: %w", i, err)
		}
	}
	return nil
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
