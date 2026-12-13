// Package approval parses and emits mintmark-accept/v1 approvals: the operator's signed approval
// of one transition of one secret, from one content hash to another (F83), exactly as
// specs/002-operator-signed-policy/contracts/approval-format.md fixes them. Parse checks the
// grammar only; the signature is checked by package sshsig against the operator signers.
package approval

import (
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/manifest"
	"github.com/StudlySpud/mintmark/internal/receipt"
)

// Version is the approval's first line, and Namespace its signature namespace.
const (
	Version   = "mintmark-accept/v1"
	Namespace = "mintmark-accept/v1"
)

// MaxSize bounds an approval.
const MaxSize = 8 << 10

// MaxPath bounds the path of a sealed file in an approval.
const MaxPath = 512

// Fields are an approval's fields (data-model.md Approval). Exactly one identity is set:
// MintedFor and Name for a minted secret, or Path for a sealed file.
type Fields struct {
	MintedFor  string
	Name       string
	Path       string
	FromSHA256 string
	ToSHA256   string
	Reason     string
	AcceptedBy string // the principal of the signing key's operator signer entry (F85)
	AcceptedAt time.Time
}

// Sealed reports whether the approval is for a sealed file (identified by path).
func (f Fields) Sealed() bool { return f.Path != "" }

// Approval is a parsed approval.
type Approval struct {
	Fields
	Manifest  []byte // the signed bytes
	Signature []byte // the decoded SSHSIG blob
}

// Error is a malformed approval.
type Error = manifest.Error

var pathChars = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

// checkPath: 1 to MaxPath bytes of [A-Za-z0-9._/-], segments separated by "/", none empty, "."
// or "..", so no leading or trailing "/".
func checkPath(v string) error {
	if len(v) < 1 || len(v) > MaxPath || !pathChars.MatchString(v) {
		return errors.New("is not 1 to 512 bytes of letters, digits, '.', '_', '-' and '/'")
	}
	for _, seg := range strings.Split(v, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("has an empty, '.' or '..' segment (or a leading or trailing '/')")
		}
	}
	return nil
}

// spec lists both identity forms as optional, in contract order; Parse then requires exactly one.
var spec = manifest.Spec{
	Kind:    "approval",
	Version: Version,
	MaxSize: MaxSize,
	Fields: []manifest.Field{
		{Key: "minted_for", Check: receipt.CheckHost},
		{Key: "name", Check: receipt.CheckName},
		{Key: "path", Check: checkPath},
		{Key: "from_sha256", Required: true, Check: receipt.CheckSHA256},
		{Key: "to_sha256", Required: true, Check: receipt.CheckSHA256},
		{Key: "reason", Required: true, Check: receipt.CheckComment},
		{Key: "accepted_by", Required: true, Check: receipt.CheckOperator},
		{Key: "accepted_at", Required: true, Check: receipt.CheckTime},
	},
}

// Parse parses an approval strictly. Anything outside the contract fails, naming the line.
func Parse(data []byte) (*Approval, error) {
	const mixed = "names both a minted secret (minted_for, name) and a sealed file (path): give one"
	doc, err := manifest.Parse(data, spec)
	if err != nil {
		// A minted-form field after path is out of order to the field table; say what is wrong.
		var e *Error
		if errors.As(err, &e) && strings.Contains(e.Msg, "out of order") && hasBothForms(data) {
			return nil, manifest.Errorf(e.Line, mixed)
		}
		return nil, err
	}
	v := doc.Values
	_, hasFor := v["minted_for"]
	_, hasName := v["name"]
	_, hasPath := v["path"]
	switch {
	case hasPath && (hasFor || hasName):
		return nil, manifest.Errorf(doc.Lines["path"], mixed)
	case hasFor && !hasName:
		return nil, manifest.Errorf(doc.Lines["minted_for"]+1, "field name is missing")
	case hasName && !hasFor:
		return nil, manifest.Errorf(doc.Lines["name"], "field minted_for is missing before name")
	case !hasFor && !hasPath:
		return nil, manifest.Errorf(2, "has no identity: minted_for and name, or path")
	case v["from_sha256"] == v["to_sha256"]:
		return nil, manifest.Errorf(doc.Lines["to_sha256"], "to_sha256 must differ from from_sha256")
	}
	a := &Approval{Manifest: doc.Manifest, Signature: doc.Signature}
	a.MintedFor, a.Name, a.Path = v["minted_for"], v["name"], v["path"]
	a.FromSHA256, a.ToSHA256, a.Reason = v["from_sha256"], v["to_sha256"], v["reason"]
	a.AcceptedBy = v["accepted_by"]
	a.AcceptedAt, _ = time.Parse(receipt.TimeLayout, v["accepted_at"])
	return a, nil
}

// hasBothForms reports whether the manifest has a path line and a minted_for or name line.
func hasBothForms(data []byte) bool {
	m, _, _ := strings.Cut(string(data), "\n\n")
	var path, minted bool
	for _, l := range strings.Split(m, "\n") {
		path = path || strings.HasPrefix(l, "path: ")
		minted = minted || strings.HasPrefix(l, "minted_for: ") || strings.HasPrefix(l, "name: ")
	}
	return path && minted
}

// Emit returns the manifest for f: the bytes the operator signs. It does not check f; Parse
// does.
func Emit(f Fields) []byte {
	var kv []manifest.KV
	if f.Path != "" {
		kv = append(kv, manifest.KV{Key: "path", Value: f.Path})
	} else {
		kv = append(kv, manifest.KV{Key: "minted_for", Value: f.MintedFor}, manifest.KV{Key: "name", Value: f.Name})
	}
	kv = append(kv,
		manifest.KV{Key: "from_sha256", Value: f.FromSHA256},
		manifest.KV{Key: "to_sha256", Value: f.ToSHA256},
		manifest.KV{Key: "reason", Value: f.Reason},
		manifest.KV{Key: "accepted_by", Value: f.AcceptedBy},
		manifest.KV{Key: "accepted_at", Value: f.AcceptedAt.UTC().Format(receipt.TimeLayout)},
	)
	return manifest.Emit(Version, kv...)
}

// Assemble joins a manifest and its armored signature into the approval file's bytes: the
// manifest, one empty line, the signature.
func Assemble(manifestBytes, armoredSig []byte) []byte {
	return manifest.Assemble(manifestBytes, armoredSig)
}

// ForSigner returns a's manifest with accepted_by set to by and every other field kept,
// accepted_at included: what is signed when an approval is re-signed with another operator's
// key (F83, F85).
func ForSigner(a *Approval, by string) []byte {
	f := a.Fields
	f.AcceptedBy = by
	return Emit(f)
}
