package client

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// ReceiptNamespace is the namespace a minter key's allowed_signers line permits (F15).
const ReceiptNamespace = "mintmark/v1"

// MinterKey is a minter's public signing key as GET /v1/signing-key gives it, checked.
type MinterKey struct {
	Name        string        // the minter's name, the line's principal
	Key         ssh.PublicKey // its public key
	Fingerprint string        // SHA256:..., computed here from the key
	Line        string        // the allowed_signers line: <name> namespaces="mintmark/v1" <key>
}

// signingKeyBody is GET /v1/signing-key's answer (contract trust-add.md).
type signingKeyBody struct {
	Name           string `json:"name"`
	PublicKey      string `json:"public_key"`
	Fingerprint    string `json:"fingerprint"`
	AllowedSigners string `json:"allowed_signers"`
}

// SigningKey calls GET /v1/signing-key, with no token, and checks the answer strictly
// (research R13): every field present and nothing else; a valid minter name; a key of a type
// receipts may be signed with (sshsig.ReceiptKeyTypes),
// written exactly as ssh-keygen writes it, without a comment; the fingerprint that key's; the
// allowed_signers line exactly what the name and key give. Anything else is a *BadResponse.
func (c *Caller) SigningKey(ctx context.Context) (*MinterKey, error) {
	body, err := c.call(ctx, http.MethodGet, "/v1/signing-key", nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	return ParseSigningKey(body)
}

// ParseSigningKey checks a GET /v1/signing-key answer; see SigningKey.
func ParseSigningKey(body []byte) (*MinterKey, error) {
	var b signingKeyBody
	if err := strictJSON(body, &b); err != nil {
		return nil, badResponse("response", "", "the answer is not the signing key's: %v", err)
	}
	bad := func(format string, a ...any) error {
		return badResponse("response", "", format, a...)
	}
	if b.Name == "" || b.PublicKey == "" || b.Fingerprint == "" || b.AllowedSigners == "" {
		return nil, bad("the answer lacks name, public_key, fingerprint or allowed_signers")
	}
	if err := receipt.CheckHost(b.Name); err != nil {
		return nil, bad("its name %q is not a valid minter name", clean(b.Name, 64))
	}
	fields := strings.Split(b.PublicKey, " ")
	if len(fields) != 2 || !slices.Contains(sshsig.ReceiptKeyTypes, fields[0]) {
		return nil, bad("its public_key is not one key without a comment, of type %s", strings.Join(sshsig.ReceiptKeyTypes, " or "))
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(fields[1])
	if err != nil {
		return nil, bad("its public_key is not valid base64")
	}
	if err := sshsig.CheckSupported(fields[0]); err != nil {
		return nil, err // this mintmark's shortcoming, not the minter's answer
	}
	key, err := ssh.ParsePublicKey(raw)
	if err != nil || key.Type() != fields[0] {
		return nil, bad("its public_key is not a valid %s key", fields[0])
	}
	if got := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))); got != b.PublicKey {
		return nil, bad("its public_key is not written as ssh-keygen writes it")
	}
	fp := sshsig.Fingerprint(key)
	if b.Fingerprint != fp {
		return nil, bad("its fingerprint %q is not its public key's (%s)", clean(b.Fingerprint, 80), fp)
	}
	line := fmt.Sprintf(`%s namespaces="%s" %s`, b.Name, ReceiptNamespace, b.PublicKey)
	if b.AllowedSigners != line {
		return nil, bad("its allowed_signers line is not the one its name and key give")
	}
	ss, err := sshsig.ParseAllowedSigners([]byte(line + "\n"))
	if err != nil || len(ss) != 1 {
		return nil, bad("its allowed_signers line does not parse")
	}
	return &MinterKey{Name: b.Name, Key: key, Fingerprint: fp, Line: line}, nil
}
