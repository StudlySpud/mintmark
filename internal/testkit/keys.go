package testkit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

// NewAgeKey makes a throwaway age identity, post-quantum hybrid when pq is true and classic
// X25519 otherwise. It writes the identity to a mode-0600 file for sops and returns that file's
// path and the recipient. The identity never leaves the test's temporary directory.
func NewAgeKey(t testing.TB, pq bool) (keyFile, recipient string) {
	t.Helper()
	var identity, rcpt string
	if pq {
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		identity, rcpt = id.String(), id.Recipient().String()
	} else {
		id, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		identity, rcpt = id.String(), id.Recipient().String()
	}
	keyFile = filepath.Join(t.TempDir(), "age-key.txt")
	if err := os.WriteFile(keyFile, []byte(identity+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return keyFile, rcpt
}

// NewSigningKey makes a throwaway ed25519 SSH key with ssh-keygen and returns the private key's
// path, for ssh-keygen -Y sign, and the public key line ("ssh-ed25519 AAAA..."). The private
// key file is only ever passed to ssh-keygen, never read (research R12).
func NewSigningKey(t testing.TB) (keyPath, publicKey string) {
	t.Helper()
	RequireTools(t)
	keyPath = filepath.Join(t.TempDir(), "id_ed25519")
	run(t, "", nil, nil, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", keyPath)
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return keyPath, strings.TrimSpace(string(pub))
}
