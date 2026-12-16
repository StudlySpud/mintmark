package seal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/StudlySpud/mintmark/internal/manifest"
	"github.com/StudlySpud/mintmark/internal/receipt"
)

// MintedVersion is a minted-file seal's first line, and MintedNamespace its signature namespace
// (contracts/minted-file-seal.md, research R11, issue #28). A minted-file seal replaces a minted
// file's receipt when the minter's signing key may have been copied: the operator vouches for the
// file, keeping the receipt's host, name, service and rotation, so a forbidden secret stays
// forbidden.
const (
	MintedVersion   = "mintmark-seal-minted/v1"
	MintedNamespace = "mintmark-seal-minted/v1"
)

// MintedFields are a minted-file seal's fields (data-model.md Minted-file seal).
type MintedFields struct {
	ContentSHA256 string
	Name          string
	Service       string
	MintedFor     string
	Rotation      string
	MintedBy      string
	MintedAt      time.Time
	ReceiptSHA256 string // SHA-256 of the replaced receipt's bytes
	SealedBy      string
	SealedAt      time.Time
}

// Minted is a parsed minted-file seal.
type Minted struct {
	MintedFields
	Manifest  []byte
	Signature []byte
}

var mintedSpec = manifest.Spec{
	Kind:    "minted-file seal",
	Version: MintedVersion,
	MaxSize: MaxSize,
	Fields: []manifest.Field{
		{Key: "content_sha256", Required: true, Check: receipt.CheckSHA256},
		{Key: "name", Required: true, Check: receipt.CheckName},
		{Key: "service", Required: true, Check: receipt.CheckService},
		{Key: "minted_for", Required: true, Check: receipt.CheckHost},
		{Key: "rotation", Required: true, Check: receipt.CheckRotation},
		{Key: "minted_by", Required: true, Check: receipt.CheckHost},
		{Key: "minted_at", Required: true, Check: receipt.CheckTime},
		{Key: "receipt_sha256", Required: true, Check: receipt.CheckSHA256},
		{Key: "sealed_by", Required: true, Check: receipt.CheckOperator},
		{Key: "sealed_at", Required: true, Check: receipt.CheckTime},
	},
}

// IsMinted reports whether data is a minted-file seal by its first line, so a reader can pick the
// parser. It says nothing about whether the rest parses.
func IsMinted(data []byte) bool {
	return bytes.HasPrefix(data, []byte(MintedVersion+"\n"))
}

// ParseMinted parses a minted-file seal strictly.
func ParseMinted(data []byte) (*Minted, error) {
	doc, err := manifest.Parse(data, mintedSpec)
	if err != nil {
		return nil, err
	}
	v := doc.Values
	m := &Minted{Manifest: doc.Manifest, Signature: doc.Signature}
	m.ContentSHA256, m.Name, m.Service, m.MintedFor = v["content_sha256"], v["name"], v["service"], v["minted_for"]
	m.Rotation, m.MintedBy, m.ReceiptSHA256, m.SealedBy = v["rotation"], v["minted_by"], v["receipt_sha256"], v["sealed_by"]
	m.MintedAt, _ = time.Parse(receipt.TimeLayout, v["minted_at"])
	m.SealedAt, _ = time.Parse(receipt.TimeLayout, v["sealed_at"])
	return m, nil
}

// EmitMinted returns the manifest for f: the bytes the operator signs.
func EmitMinted(f MintedFields) []byte {
	return manifest.Emit(MintedVersion,
		manifest.KV{Key: "content_sha256", Value: f.ContentSHA256},
		manifest.KV{Key: "name", Value: f.Name},
		manifest.KV{Key: "service", Value: f.Service},
		manifest.KV{Key: "minted_for", Value: f.MintedFor},
		manifest.KV{Key: "rotation", Value: f.Rotation},
		manifest.KV{Key: "minted_by", Value: f.MintedBy},
		manifest.KV{Key: "minted_at", Value: f.MintedAt.UTC().Format(receipt.TimeLayout)},
		manifest.KV{Key: "receipt_sha256", Value: f.ReceiptSHA256},
		manifest.KV{Key: "sealed_by", Value: f.SealedBy},
		manifest.KV{Key: "sealed_at", Value: f.SealedAt.UTC().Format(receipt.TimeLayout)},
	)
}

// FromReceipt returns the fields a minted-file seal copies from rc, for the receipt bytes data.
func FromReceipt(rc *receipt.Receipt, data []byte, by string, at time.Time) MintedFields {
	return MintedFields{ContentSHA256: rc.ContentSHA256, Name: rc.Name, Service: rc.Service, MintedFor: rc.MintedFor,
		Rotation: rc.Rotation, MintedBy: rc.MintedBy, MintedAt: rc.MintedAt, ReceiptSHA256: sha256Hex(data),
		SealedBy: by, SealedAt: at}
}

// Receipt returns the receipt fields the seal stands for (verify's checks 6, 7, 9, the summary,
// the ledger). Requester, request id and comment are not carried: nothing judges them.
func (m *Minted) Receipt() receipt.Fields {
	return receipt.Fields{ContentSHA256: m.ContentSHA256, Name: m.Name, Service: m.Service, MintedFor: m.MintedFor,
		Rotation: m.Rotation, MintedBy: m.MintedBy, MintedAt: m.MintedAt}
}

// SameRecord reports whether a and b vouch for the same thing: every field but sealed_by, which
// re-signing changes (F85).
func SameRecord(a, b *Minted) bool {
	x, y := a.MintedFields, b.MintedFields
	return x.ContentSHA256 == y.ContentSHA256 && x.Name == y.Name && x.Service == y.Service && x.MintedFor == y.MintedFor &&
		x.Rotation == y.Rotation && x.MintedBy == y.MintedBy && x.MintedAt.Equal(y.MintedAt) &&
		x.ReceiptSHA256 == y.ReceiptSHA256 && x.SealedAt.Equal(y.SealedAt)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ForSignerMinted returns the manifest to sign when m is re-signed by the operator named by.
func ForSignerMinted(m *Minted, by string) []byte {
	f := m.MintedFields
	f.SealedBy = by
	return EmitMinted(f)
}
