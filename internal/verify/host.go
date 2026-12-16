package verify

import (
	"github.com/StudlySpud/mintmark/internal/approval"
	"slices"
	"strings"
	"time"
)

// Secret kinds on a host (contract ledger-format.md).
const (
	KindMintedSecret = "minted" // a receipt (or, from phase 8, a minted-file seal)
	KindSealedSecret = "sealed" // a hand-written file's seal
)

// HostSecret is one secret file a host-mode run verified, as render and the ledger need it
// (research R7): no second read of the file, its receipt or its seal.
type HostSecret struct {
	Path          string
	Kind          string // KindMintedSecret or KindSealedSecret
	Dotenv        bool   // a dotenv secret file, which render writes to the .env
	Name          string // minted: the receipt's name
	Service       string // minted
	MintedFor     string // minted
	Rotation      string // minted
	SignedAt      time.Time
	ContentSHA256 string
	Variables     []string // dotenv: the names the file defines, in order
	// Approval is the path of a verified approval beside the file, "" when none, and
	// ApprovalFields what it says (signed by a pinned operator key: checked).
	Approval       string
	ApprovalFields *approval.Fields
	// Data is the file exactly as verified, so that render decrypts these bytes and never reads
	// the file a second time (a file changed in between would otherwise reach the .env).
	Data []byte
}

// hostSecrets lists the verified secret files in scope, sorted by path.
func (c *checker) hostSecrets() []HostSecret {
	var out []HostSecret
	for _, rp := range sortedKeys(c.receipts) {
		p := strings.TrimSuffix(rp, receiptSuffix)
		if !c.inScope(p) {
			continue
		}
		rc, f := c.receipts[rp], c.files[p]
		hs := HostSecret{Path: p, Kind: KindMintedSecret, Dotenv: true, Name: rc.Name, Service: rc.Service,
			MintedFor: rc.MintedFor, Rotation: rc.Rotation, SignedAt: rc.MintedAt, ContentSHA256: rc.ContentSHA256}
		if f != nil {
			hs.Variables = slices.Clone(f.Variables)
		}
		if e := c.tree.get(p); e != nil {
			hs.Data = e.data
		}
		out = append(out, hs)
	}
	for _, sp := range sortedKeys(c.seals) {
		p := strings.TrimSuffix(sp, sealSuffix)
		if !c.inScope(p) {
			continue
		}
		s, sf := c.seals[sp], c.sealed[p]
		hs := HostSecret{Path: p, Kind: KindSealedSecret, SignedAt: s.SealedAt, ContentSHA256: s.ContentSHA256}
		if e := c.tree.get(p); e != nil {
			hs.Data = e.data
		}
		if sf != nil && sf.dotenv != nil {
			hs.Dotenv = isDotenvSecret(c.tree.get(p))
			hs.Variables = slices.Clone(sf.dotenv.Variables)
		}
		out = append(out, hs)
	}
	for i := range out {
		if a, ok := c.approvals[out[i].Path+acceptSuffix]; ok {
			out[i].Approval = out[i].Path + acceptSuffix
			f := a.Fields
			out[i].ApprovalFields = &f
		}
	}
	slices.SortFunc(out, func(a, b HostSecret) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// HostDeletion is a verified deletion approval, as render needs it to retire a ledger entry.
type HostDeletion struct {
	Path          string
	MintedFor     string
	Name          string
	DeletedSHA256 string
}

// hostDeletions lists the verified deletion approvals, by path.
func (c *checker) hostDeletions() []HostDeletion {
	out := []HostDeletion{}
	for _, p := range sortedKeys(c.deletions) {
		d := c.deletions[p]
		out = append(out, HostDeletion{Path: p, MintedFor: d.MintedFor, Name: d.Name, DeletedSHA256: d.DeletedSHA256})
	}
	return out
}
