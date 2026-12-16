// Package deletion parses and emits mintmark-delete/v1 deletion approvals: the operator's signed
// approval to delete one rotation: forbidden secret, which also retires its name on every host
// that deployed it (F47, F73, F83; issues #27, #12), as
// specs/005-mint-client-render/contracts/deletion-approval.md fixes them. Parse checks the
// grammar only; the signature is checked by package sshsig against the operator signers.
package deletion

import (
	"path"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/manifest"
	"github.com/StudlySpud/mintmark/internal/receipt"
)

// Version is the file's first line, and Namespace its signature namespace.
const (
	Version   = "mintmark-delete/v1"
	Namespace = "mintmark-delete/v1"
)

// MaxSize bounds a deletion approval.
const MaxSize = 8 << 10

// Dir is the folder, from the repository root, that holds every deletion approval; Suffix ends
// each file name.
const (
	Dir    = ".mintmark/deleted"
	Suffix = ".delete"
)

// Fields are a deletion approval's fields (data-model.md Deletion approval).
type Fields struct {
	MintedFor     string
	Name          string
	Service       string
	DeletedSHA256 string
	Reason        string
	AcceptedBy    string
	AcceptedAt    time.Time
}

// Approval is a parsed deletion approval.
type Approval struct {
	Fields
	Manifest  []byte
	Signature []byte
}

// Error is a malformed deletion approval.
type Error = manifest.Error

var spec = manifest.Spec{
	Kind:    "deletion approval",
	Version: Version,
	MaxSize: MaxSize,
	Fields: []manifest.Field{
		{Key: "minted_for", Required: true, Check: receipt.CheckHost},
		{Key: "name", Required: true, Check: receipt.CheckName},
		{Key: "service", Required: true, Check: receipt.CheckService},
		{Key: "deleted_sha256", Required: true, Check: receipt.CheckSHA256},
		{Key: "reason", Required: true, Check: receipt.CheckComment},
		{Key: "accepted_by", Required: true, Check: receipt.CheckOperator},
		{Key: "accepted_at", Required: true, Check: receipt.CheckTime},
	},
}

// PathFor is where the deletion approval for minted_for and name lives.
func PathFor(mintedFor, name string) string {
	return Dir + "/" + mintedFor + "/" + name + Suffix
}

// IsPath reports whether p is in the deletion approvals' folder and ends in .delete: a file
// verify reads as a deletion approval.
func IsPath(p string) bool {
	return strings.HasSuffix(p, Suffix) && strings.HasPrefix(p, Dir+"/")
}

// Parse parses a deletion approval strictly.
func Parse(data []byte) (*Approval, error) {
	doc, err := manifest.Parse(data, spec)
	if err != nil {
		return nil, err
	}
	v := doc.Values
	a := &Approval{Manifest: doc.Manifest, Signature: doc.Signature}
	a.MintedFor, a.Name, a.Service = v["minted_for"], v["name"], v["service"]
	a.DeletedSHA256, a.Reason, a.AcceptedBy = v["deleted_sha256"], v["reason"], v["accepted_by"]
	a.AcceptedAt, _ = time.Parse(receipt.TimeLayout, v["accepted_at"])
	return a, nil
}

// CheckPath reports whether the approval sits at the path its fields derive: folder minted_for,
// file name NAME.delete.
func (a *Approval) CheckPath(p string) bool {
	return path.Clean(p) == p && p == PathFor(a.MintedFor, a.Name)
}

// Emit returns the manifest for f: the bytes the operator signs.
func Emit(f Fields) []byte {
	return manifest.Emit(Version,
		manifest.KV{Key: "minted_for", Value: f.MintedFor},
		manifest.KV{Key: "name", Value: f.Name},
		manifest.KV{Key: "service", Value: f.Service},
		manifest.KV{Key: "deleted_sha256", Value: f.DeletedSHA256},
		manifest.KV{Key: "reason", Value: f.Reason},
		manifest.KV{Key: "accepted_by", Value: f.AcceptedBy},
		manifest.KV{Key: "accepted_at", Value: f.AcceptedAt.UTC().Format(receipt.TimeLayout)},
	)
}

// Assemble joins a manifest and its armored signature into the file's bytes.
func Assemble(manifestBytes, armoredSig []byte) []byte {
	return manifest.Assemble(manifestBytes, armoredSig)
}

// ForSigner returns a's manifest with accepted_by set to by, every other field kept: what is
// signed when it is re-signed with another operator's key.
func ForSigner(a *Approval, by string) []byte {
	f := a.Fields
	f.AcceptedBy = by
	return Emit(f)
}
