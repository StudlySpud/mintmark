package testkit

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Security-key (FIDO) key types, as OpenSSH names them (F39).
const (
	SKEd25519 = "sk-ssh-ed25519@openssh.com"
	SKECDSA   = "sk-ecdsa-sha2-nistp256@openssh.com"
)

// SKFlagUserPresent is the authenticator flag that says the user touched the device.
const SKFlagUserPresent = 0x01

// skApplication is the application string ssh-keygen gives a security key by default.
const skApplication = "ssh:"

// SKKey is a throwaway stand-in for a hardware security key (research R2): it holds an ordinary
// Ed25519 or P-256 key in memory and produces public keys and SSHSIG signatures in exactly the
// wire format OpenSSH writes for a real device. Test-only: no hardware is needed in CI, and
// every signature it makes can be checked with ssh-keygen -Y verify.
type SKKey struct {
	Type string
	ed   ed25519.PrivateKey
	ec   *ecdsa.PrivateKey
}

// NewSKKey makes a throwaway security-key stand-in of keyType (SKEd25519 or SKECDSA).
func NewSKKey(t testing.TB, keyType string) *SKKey {
	t.Helper()
	k := &SKKey{Type: keyType}
	var err error
	switch keyType {
	case SKEd25519:
		_, k.ed, err = ed25519.GenerateKey(rand.Reader)
	case SKECDSA:
		k.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		t.Fatalf("NewSKKey: unknown key type %q", keyType)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// wire returns the public key in SSH wire format.
func (k *SKKey) wire() []byte {
	switch k.Type {
	case SKEd25519:
		return ssh.Marshal(struct {
			Type        string
			Key         []byte
			Application string
		}{SKEd25519, []byte(k.ed.Public().(ed25519.PublicKey)), skApplication})
	default:
		pub, err := k.ec.PublicKey.ECDH()
		if err != nil {
			panic(err)
		}
		return ssh.Marshal(struct {
			Type        string
			Curve       string
			Q           []byte
			Application string
		}{SKECDSA, "nistp256", pub.Bytes(), skApplication})
	}
}

// PublicKey returns the authorized-keys line, "sk-... AAAA...", with no comment.
func (k *SKKey) PublicKey() string {
	return k.Type + " " + base64.StdEncoding.EncodeToString(k.wire())
}

// SSHPublicKey returns the parsed public key.
func (k *SKKey) SSHPublicKey(t testing.TB) ssh.PublicKey {
	t.Helper()
	pub, err := ssh.ParsePublicKey(k.wire())
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// Sign returns an armored SSHSIG signature over message in namespace, hashed with SHA-512 as
// ssh-keygen does, with the given authenticator flags and counter. Pass SKFlagUserPresent for a
// signature made with a touch; 0 makes one the verifier must refuse.
func (k *SKKey) Sign(t testing.TB, message []byte, namespace string, flags byte, counter uint32) []byte {
	t.Helper()
	h := sha512.Sum512(message)
	signed := []byte("SSHSIG")
	for _, f := range [][]byte{[]byte(namespace), nil, []byte("sha512"), h[:]} {
		signed = ssh.Marshal(struct {
			Prefix []byte `ssh:"rest"`
			Field  []byte
		}{signed, f})
	}

	// What the authenticator signs: SHA-256 of the application, the flags, the counter and
	// SHA-256 of the data (OpenSSH PROTOCOL.u2f).
	app := sha256.Sum256([]byte(skApplication))
	data := sha256.Sum256(signed)
	original := append([]byte{}, app[:]...)
	original = append(original, flags)
	original = binary.BigEndian.AppendUint32(original, counter)
	original = append(original, data[:]...)

	var blob []byte
	switch k.Type {
	case SKEd25519:
		blob = ed25519.Sign(k.ed, original)
	default:
		digest := sha256.Sum256(original)
		r, s, err := ecdsa.Sign(rand.Reader, k.ec, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		blob = ssh.Marshal(struct{ R, S *big.Int }{r, s})
	}
	rest := binary.BigEndian.AppendUint32([]byte{flags}, counter)
	sig := ssh.Marshal(&ssh.Signature{Format: k.Type, Blob: blob, Rest: rest})

	full := ssh.Marshal(struct {
		Magic     []byte `ssh:"rest"`
		Version   uint32
		PublicKey []byte
		Namespace string
		Reserved  string
		HashAlg   string
		Signature []byte
	}{[]byte("SSHSIG"), 1, k.wire(), namespace, "", "sha512", sig})
	return armor(full)
}

// armor wraps an SSHSIG blob exactly as ssh-keygen -Y sign writes it.
func armor(blob []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(enc) > 70 {
		b.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	b.WriteString(enc + "\n-----END SSH SIGNATURE-----\n")
	return []byte(b.String())
}
