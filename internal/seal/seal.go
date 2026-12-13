// Package seal parses and emits mintmark-seal/v1 seals: the operator's signed approval of one
// hand-written ciphertext (F72), exactly as
// specs/002-operator-signed-policy/contracts/seal-format.md fixes them. Parse checks the grammar
// only; the signature is checked by package sshsig against the operator signers.
package seal

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/manifest"
	"github.com/StudlySpud/mintmark/internal/receipt"
)

// Version is the seal's first line, and Namespace its signature namespace.
const (
	Version   = "mintmark-seal/v1"
	Namespace = "mintmark-seal/v1"
)

// MaxSize bounds a seal.
const MaxSize = 64 << 10

// MaxNames bounds the names of a sealed dotenv file.
const MaxNames = 1024

// Fields are a seal's fields (data-model.md Seal).
type Fields struct {
	ContentSHA256 string
	Names         []string // dotenv files only, sorted by byte value; nil otherwise
	SealedBy      string   // the principal of the signing key's operator signer entry (F85)
	SealedAt      time.Time
}

// Seal is a parsed seal.
type Seal struct {
	Fields
	Manifest  []byte // the signed bytes
	Signature []byte // the decoded SSHSIG blob
}

// Error is a malformed seal.
type Error = manifest.Error

// sealedName is a variable name in a hand-written dotenv file (research R7).
var sealedName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// checkNames: 1 to MaxNames names, each sealedName and not starting sops_, sorted by byte value,
// no duplicates, separated by "," alone.
func checkNames(v string) error {
	names := strings.Split(v, ",")
	if len(names) > MaxNames {
		return fmt.Errorf("is not 1 to %d names", MaxNames)
	}
	for i, n := range names {
		switch {
		case !sealedName.MatchString(n):
			return fmt.Errorf("has %q, which is not a valid variable name", n)
		case strings.HasPrefix(n, "sops_"):
			return fmt.Errorf("has %q, which starts with sops_", n)
		case i > 0 && n == names[i-1]:
			return fmt.Errorf("lists %s twice", n)
		case i > 0 && n < names[i-1]:
			return fmt.Errorf("is not sorted: %s comes after %s", n, names[i-1])
		}
	}
	return nil
}

var spec = manifest.Spec{
	Kind:    "seal",
	Version: Version,
	MaxSize: MaxSize,
	Fields: []manifest.Field{
		{Key: "content_sha256", Required: true, Check: receipt.CheckSHA256},
		{Key: "names", Required: false, Check: checkNames},
		{Key: "sealed_by", Required: true, Check: receipt.CheckOperator},
		{Key: "sealed_at", Required: true, Check: receipt.CheckTime},
	},
}

// Parse parses a seal strictly. Anything outside the contract fails, naming the line. Whether
// names belongs (dotenv or not) is checked by CheckFormat, which needs the sealed file.
func Parse(data []byte) (*Seal, error) {
	doc, err := manifest.Parse(data, spec)
	if err != nil {
		return nil, err
	}
	s := &Seal{Manifest: doc.Manifest, Signature: doc.Signature}
	s.ContentSHA256 = doc.Values["content_sha256"]
	if v, ok := doc.Values["names"]; ok {
		s.Names = strings.Split(v, ",")
	}
	s.SealedBy = doc.Values["sealed_by"]
	s.SealedAt, _ = time.Parse(receipt.TimeLayout, doc.Values["sealed_at"])
	return s, nil
}

// CheckFormat checks that names is present exactly when the sealed file is a dotenv file.
func (s *Seal) CheckFormat(dotenv bool) error {
	switch {
	case dotenv && s.Names == nil:
		return errors.New("seal of a dotenv file has no names field")
	case !dotenv && s.Names != nil:
		return errors.New("seal of a file that is not dotenv has a names field")
	}
	return nil
}

// Emit returns the manifest for f: the bytes the operator signs. It does not check f; Parse
// does.
func Emit(f Fields) []byte {
	kv := []manifest.KV{{Key: "content_sha256", Value: f.ContentSHA256}}
	if f.Names != nil {
		kv = append(kv, manifest.KV{Key: "names", Value: strings.Join(f.Names, ",")})
	}
	kv = append(kv, manifest.KV{Key: "sealed_by", Value: f.SealedBy})
	kv = append(kv, manifest.KV{Key: "sealed_at", Value: f.SealedAt.UTC().Format(receipt.TimeLayout)})
	return manifest.Emit(Version, kv...)
}

// Assemble returns a whole seal: manifest, empty line, armored signature.
func Assemble(manifestBytes, armoredSig []byte) []byte {
	return manifest.Assemble(manifestBytes, armoredSig)
}

// ForSigner returns the manifest to sign when s is re-signed by the operator named by (FR-010,
// F85): s's own manifest with sealed_by set to by and every other field, sealed_at included,
// unchanged. Signing it and passing both to Assemble gives the re-signed seal.
func ForSigner(s *Seal, by string) []byte {
	f := s.Fields
	f.SealedBy = by
	return Emit(f)
}
