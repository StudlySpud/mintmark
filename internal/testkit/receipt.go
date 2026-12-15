package testkit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Fields are a receipt's fields. Mint fills any left empty with a valid default; tests set them,
// or rewrite the manifest with Rewrite, to make every malformed variant.
type Fields struct {
	ContentSHA256 string // default: the file's content hash, by the F16 definition
	Name          string // default: the file's first key
	Service       string // default "myapp"
	MintedFor     string // default "app-host-01"
	Rotation      string // default "allowed"
	Requester     string // default "agent-cloud"
	RequesterID   string // default "tok_7Q2mX4pLr9WcK3vN8sYd1B"
	MintedBy      string // default "mint-01"
	RequestID     string // default: a random version 4 UUID
	MintedAt      string // default: 2026-12-03T04:05:06Z plus one second per receipt made so far, so a later receipt is newer, as a later mint's is
	Comment       string // default: no comment line

	Namespace string              // signature namespace, default "mintmark/v1"
	HashAlg   string              // signature hash, default sha512 (ssh-keygen's own default)
	Rewrite   func([]byte) []byte // if set, applied to the manifest before signing
}

// mintedAtCount makes each default minted_at one second after the previous one.
var mintedAtCount atomic.Int64

func nextMintedAt() string {
	return time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC).Add(time.Duration(mintedAtCount.Add(1)-1) * time.Second).Format("2006-01-02T15:04:05Z")
}

// recipientLine is the F16 definition of a recipient line, kept separate from the product code's
// own so the two check each other.
var recipientLine = regexp.MustCompile(`^sops_age__list_[0-9]+__map_(recipient|enc)=`)

// ContentHash is the F16 content hash of a secret file: SHA-256 over every line that is not a
// recipient line, as grep -vE '...' FILE | sha256sum computes it.
func ContentHash(file []byte) string {
	h := sha256.New()
	for _, line := range strings.SplitAfter(string(file), "\n") {
		if line != "" && !recipientLine.MatchString(line) {
			h.Write([]byte(line))
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// NewRequestID returns a random version 4 UUID in canonical lowercase form.
func NewRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Manifest builds the manifest for f, with defaults filled from file, per the receipt contract.
func Manifest(f Fields, file []byte) []byte {
	def := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	name := f.Name
	if name == "" {
		name, _, _ = strings.Cut(string(file), "=")
	}
	var b strings.Builder
	b.WriteString("mintmark/v1\n")
	b.WriteString("content_sha256: " + def(f.ContentSHA256, ContentHash(file)) + "\n")
	b.WriteString("name: " + name + "\n")
	b.WriteString("service: " + def(f.Service, "myapp") + "\n")
	b.WriteString("minted_for: " + def(f.MintedFor, "app-host-01") + "\n")
	b.WriteString("rotation: " + def(f.Rotation, "allowed") + "\n")
	b.WriteString("requester: " + def(f.Requester, "agent-cloud") + "\n")
	b.WriteString("requester_id: " + def(f.RequesterID, "tok_7Q2mX4pLr9WcK3vN8sYd1B") + "\n")
	b.WriteString("minted_by: " + def(f.MintedBy, "mint-01") + "\n")
	b.WriteString("request_id: " + def(f.RequestID, NewRequestID()) + "\n")
	b.WriteString("minted_at: " + def(f.MintedAt, nextMintedAt()) + "\n")
	if f.Comment != "" {
		b.WriteString("comment: " + f.Comment + "\n")
	}
	m := []byte(b.String())
	if f.Rewrite != nil {
		m = f.Rewrite(m)
	}
	return m
}

// Sign signs message with ssh-keygen -Y sign and returns the armored signature.
func Sign(t testing.TB, keyPath string, message []byte, namespace, hashAlg string) []byte {
	t.Helper()
	if namespace == "" {
		namespace = "mintmark/v1"
	}
	msgFile := filepath.Join(t.TempDir(), "manifest")
	if err := os.WriteFile(msgFile, message, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-Y", "sign", "-q", "-f", keyPath, "-n", namespace}
	if hashAlg != "" {
		args = append(args, "-O", "hashalg="+hashAlg)
	}
	run(t, "", nil, nil, "ssh-keygen", append(args, msgFile)...)
	sig, err := os.ReadFile(msgFile + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// Mint writes <path>.mint for the secret file at path in the repository, signed with the SSH
// key at keyPath, and returns the receipt's bytes.
func Mint(t testing.TB, r *Repo, path, keyPath string, f Fields) []byte {
	t.Helper()
	manifest := Manifest(f, r.ReadFile(path))
	receipt := append(append(manifest, '\n'), Sign(t, keyPath, manifest, f.Namespace, f.HashAlg)...)
	r.WriteFile(path+".mint", receipt)
	return receipt
}

// AllowedSigner is the allowed_signers line for a minter name and public key, as the minter's
// signing-key show prints it (F33, F84).
func AllowedSigner(name, publicKey string) string {
	return name + ` namespaces="mintmark/v1" ` + publicKey
}
