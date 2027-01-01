// Package sshsig verifies SSH signatures (OpenSSH PROTOCOL.sshsig) against an allowed_signers
// file, in process and with public keys only (research R4, R5). Signing is never done here: it
// is ssh-keygen's job (invariant 2).
package sshsig

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	armorBegin   = "-----BEGIN SSH SIGNATURE-----"
	armorEnd     = "-----END SSH SIGNATURE-----"
	armorLineLen = 70
	magic        = "SSHSIG"

	// skUserPresent is the authenticator flag that says the user touched the device.
	skUserPresent = 0x01

	// HashAlg is the only hash accepted in this version: ssh-keygen's default.
	HashAlg = "sha512"
)

// OperatorKeyTypes are the key types an operator key may have, in the operator signer files and
// on every operator signature: policy, .sops.yaml, seals and approvals (F39, issue #64). Types are
// added, never removed.
var OperatorKeyTypes = []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoED25519, ssh.KeyAlgoMLDSA44Ed25519}

// ReceiptKeyTypes are the key types a receipt may be signed with, and so the types a minter's
// signing key may have, there and in allowed_signers. Types are added, never removed.
var ReceiptKeyTypes = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoMLDSA44Ed25519}

// CheckSupported returns an error saying what to do when this build of mintmark cannot verify
// signatures by keys of keyType: ML-DSA needs Go 1.27 or later, without the FIPS 140-3 module
// v1.0.0 (golang.org/x/crypto/ssh). A type unknown to everyone is not its concern.
func CheckSupported(keyType string) error {
	// A key of that type and nothing else: refused as unsupported, or as cut short.
	_, err := ssh.ParsePublicKey(appendString(nil, []byte(keyType)))
	if errors.Is(err, errors.ErrUnsupported) {
		return fmt.Errorf("this build of mintmark (%s) cannot check %s signatures: use a released mintmark, or build it with Go 1.27 or later and without GOFIPS140=v1.0.0", runtime.Version(), keyType)
	}
	return nil
}

// Fingerprint returns the key's fingerprint as ssh-keygen -l prints it: "SHA256:" and the
// unpadded base64 SHA-256 of the key's wire form.
func Fingerprint(k ssh.PublicKey) string { return ssh.FingerprintSHA256(k) }

func isSK(keyType string) bool {
	return keyType == ssh.KeyAlgoSKED25519 || keyType == ssh.KeyAlgoSKECDSA256
}

// Signature is a decoded SSHSIG blob.
type Signature struct {
	PublicKey ssh.PublicKey
	Namespace string
	HashAlg   string
	Sig       *ssh.Signature
}

// Unarmor decodes an armored SSH signature exactly as ssh-keygen -Y sign writes it: the BEGIN
// line, base64 lines of 70 characters except the last (1 to 70), the END line, each ending in
// LF, and nothing else.
func Unarmor(armored []byte) ([]byte, error) {
	s := string(armored)
	if !strings.HasSuffix(s, "\n") {
		return nil, errors.New("signature does not end in LF")
	}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if len(lines) < 3 || lines[0] != armorBegin {
		return nil, errors.New("signature does not start with " + armorBegin)
	}
	if lines[len(lines)-1] != armorEnd {
		return nil, errors.New("signature does not end with " + armorEnd + " (or has content after it)")
	}
	body := lines[1 : len(lines)-1]
	var b strings.Builder
	for i, l := range body {
		last := i == len(body)-1
		if len(l) == 0 || len(l) > armorLineLen || (!last && len(l) != armorLineLen) {
			return nil, fmt.Errorf("signature line %d is not %d characters", i+2, armorLineLen)
		}
		b.WriteString(l)
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(b.String())
	if err != nil {
		return nil, errors.New("signature is not valid base64")
	}
	return blob, nil
}

// ParseSignature decodes an SSHSIG blob: version 1, a public key, the namespace, an empty
// reserved field, the hash algorithm and the signature, with nothing after it. A security-key
// signature carries exactly its flags and counter after the signature value; any other carries
// nothing. Which key types are acceptable is decided by VerifyWith.
func ParseSignature(blob []byte) (*Signature, error) {
	if !bytes.HasPrefix(blob, []byte(magic)) {
		return nil, errors.New("not an SSHSIG signature")
	}
	r := blob[len(magic):]
	version, ok := readUint32(&r)
	if !ok || version != 1 {
		return nil, errors.New("unsupported SSHSIG version")
	}
	pub, ok1 := readString(&r)
	ns, ok2 := readString(&r)
	reserved, ok3 := readString(&r)
	hash, ok4 := readString(&r)
	sigBlob, ok5 := readString(&r)
	if !(ok1 && ok2 && ok3 && ok4 && ok5) || len(r) != 0 {
		return nil, errors.New("malformed SSHSIG signature")
	}
	if len(reserved) != 0 {
		return nil, errors.New("SSHSIG reserved field is not empty")
	}
	key, err := ssh.ParsePublicKey(pub)
	if errors.Is(err, errors.ErrUnsupported) {
		typ, _ := readString(&pub)
		return nil, CheckSupported(string(typ))
	}
	if err != nil {
		return nil, errors.New("malformed public key in signature")
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(sigBlob, sig); err != nil {
		return nil, errors.New("malformed signature value")
	}
	wantRest := 0
	if isSK(sig.Format) {
		wantRest = 5 // flags byte and uint32 counter
	}
	if len(sig.Rest) != wantRest {
		return nil, errors.New("malformed signature value")
	}
	return &Signature{PublicKey: key, Namespace: string(ns), HashAlg: string(hash), Sig: sig}, nil
}

// VerifyError is why a signature did not verify.
type VerifyError struct {
	Msg string
}

func (e *VerifyError) Error() string { return e.Msg }

func verifyErr(format string, a ...any) error {
	return &VerifyError{Msg: fmt.Sprintf(format, a...)}
}

// Verify checks a receipt signature: a valid signature of a ReceiptKeyTypes type over message in
// namespace, by a key listed in signers on an entry that names principal, permits namespace and is valid
// at the time at (research R5: the receipt's minted_at, not the current time). It returns that
// entry.
func Verify(message []byte, sig *Signature, namespace, principal string, at time.Time, signers []Signer) (*Signer, error) {
	return VerifyWith(message, sig, Options{Namespace: namespace, Principal: principal, KeyTypes: ReceiptKeyTypes, At: at}, signers)
}

// Options says what VerifyWith accepts.
type Options struct {
	Namespace string
	// Principal the entry must name: a receipt's minted_by (F84), a seal's sealed_by or an
	// approval's accepted_by (F85). Empty accepts any: the policy and .sops.yaml carry no name.
	Principal string
	// KeyTypes the signing key may have.
	KeyTypes []string
	// At is the time the entry must be valid at.
	At time.Time
	// AtNow says At is the current time, so a refusal says "now" rather than a timestamp that
	// would differ from one run to the next.
	AtNow bool
	// SignersFile names the signers in a refusal: "allowed_signers" (the minter's keys) when
	// empty, OperatorSignersName for the operator's.
	SignersFile string
}

// OperatorSignersName is what a refusal calls the operator's signer file.
const OperatorSignersName = "the operator signers"

// VerifyWith checks that sig is a valid signature over message as o describes, by a key listed
// in signers, and returns the entry that allows it. A security-key signature must have the
// user-presence flag set (F39, research R2): ssh-keygen -Y verify does not check it, Mintmark
// does.
func VerifyWith(message []byte, sig *Signature, o Options, signers []Signer) (*Signer, error) {
	namespace, principal := o.Namespace, o.Principal
	if sig.Namespace != namespace {
		return nil, verifyErr("signature namespace is %q, not %q", sig.Namespace, namespace)
	}
	if sig.HashAlg != HashAlg {
		return nil, verifyErr("signature hash is %q, not %q", sig.HashAlg, HashAlg)
	}
	keyType := sig.PublicKey.Type()
	if !slices.Contains(o.KeyTypes, keyType) || sig.Sig.Format != keyType {
		return nil, verifyErr("signature key type is %q, not one of %s", keyType, strings.Join(o.KeyTypes, ", "))
	}
	if isSK(keyType) && (len(sig.Sig.Rest) != 5 || sig.Sig.Rest[0]&skUserPresent == 0) {
		return nil, verifyErr("security-key signature was made without a touch (user-presence flag not set)")
	}
	h := sha512.Sum512(message)
	signed := []byte(magic)
	for _, field := range [][]byte{[]byte(namespace), nil, []byte(HashAlg), h[:]} {
		signed = appendString(signed, field)
	}
	if err := sig.PublicKey.Verify(signed, sig.Sig); err != nil {
		return nil, verifyErr("signature does not match the signed content")
	}

	fp := ssh.FingerprintSHA256(sig.PublicKey)
	keyBytes := sig.PublicKey.Marshal()
	var entries []*Signer
	for i := range signers {
		if bytes.Equal(signers[i].PublicKey.Marshal(), keyBytes) {
			entries = append(entries, &signers[i])
		}
	}
	if len(entries) == 0 {
		file := o.SignersFile
		if file == "" {
			file = "allowed_signers"
		}
		return nil, verifyErr("signing key %s is not in %s", fp, file)
	}
	var reasons []string
	for _, e := range entries {
		switch {
		case principal != "" && !e.HasPrincipal(principal):
			reasons = append(reasons, fmt.Sprintf("line %d lists %s, not %s (the signed name must be one of the entry's principals)",
				e.Line, strings.Join(e.Principals, ","), principal))
		case !e.PermitsNamespace(namespace):
			reasons = append(reasons, fmt.Sprintf("line %d does not permit namespace %s", e.Line, namespace))
		case !e.ValidAt(o.At):
			when := "at " + o.At.UTC().Format(time.RFC3339)
			if o.AtNow {
				when = "now"
			}
			reasons = append(reasons, fmt.Sprintf("line %d is not valid %s", e.Line, when))
		default:
			return e, nil
		}
	}
	if principal == "" {
		return nil, verifyErr("signing key %s is not allowed to sign: %s", fp, strings.Join(reasons, "; "))
	}
	return nil, verifyErr("signing key %s is not allowed to sign as %s: %s", fp, principal, strings.Join(reasons, "; "))
}

func readUint32(r *[]byte) (uint32, bool) {
	if len(*r) < 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(*r)
	*r = (*r)[4:]
	return v, true
}

func readString(r *[]byte) ([]byte, bool) {
	n, ok := readUint32(r)
	if !ok || uint64(n) > uint64(len(*r)) {
		return nil, false
	}
	s := (*r)[:n]
	*r = (*r)[n:]
	return s, true
}

func appendString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// CheckSignedBy checks that armored is a valid signature over message in namespace by exactly
// key: the minter checking its own receipt signature before it returns it. No allowed_signers
// entry is involved; the key is the one the caller loaded.
func CheckSignedBy(message, armored []byte, namespace string, key ssh.PublicKey) error {
	blob, err := Unarmor(armored)
	if err != nil {
		return err
	}
	sig, err := ParseSignature(blob)
	if err != nil {
		return err
	}
	_, err = VerifyWith(message, sig, Options{Namespace: namespace, KeyTypes: []string{key.Type()}, AtNow: true},
		[]Signer{{Line: 1, PublicKey: key}})
	return err
}
