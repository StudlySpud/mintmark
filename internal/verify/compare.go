package verify

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
)

// Change kinds (data-model.md Change).
const (
	KindAdded   = "added"
	KindRotated = "rotated"
	KindRekeyed = "rekeyed"
	KindMoved   = "moved"
	KindDeleted = "deleted"
)

// Change is one entry of the change summary: a secret, by identity (minted_for, name), that
// differs between the base and the change (data-model.md Change).
type Change struct {
	Kind      string `json:"kind"`
	MintedFor string `json:"minted_for"`
	Name      string `json:"name"`
	Service   string `json:"service"`
	Rotation  string `json:"rotation"`
	MintedBy  string `json:"minted_by"`
	Path      string `json:"path"`      // in the change; "" for a deletion
	FromPath  string `json:"from_path"` // at the base; "" for an addition
}

// isTrustFile reports whether p is a trust file: .sops.yaml or anything under .mintmark/ (FR-011).
func isTrustFile(p string) bool {
	return p == ".sops.yaml" || strings.HasPrefix(p, ".mintmark/")
}

// trust-files: with --base, .sops.yaml and everything under .mintmark/ are byte-identical to the
// base (F59). Not narrowed by path arguments.
func (c *checker) checkTrustFiles() *Failure {
	if c.base == nil {
		return nil
	}
	var paths []string
	for _, t := range []*tree{c.base, c.tree} {
		for _, p := range t.paths {
			if isTrustFile(p) && !slices.Contains(paths, p) {
				paths = append(paths, p)
			}
		}
	}
	slices.Sort(paths)
	for _, p := range paths {
		was, now := c.base.files[p], c.tree.files[p]
		if now != nil && (was == nil || !was.same(now)) && len(now.data) <= sopsfile.MaxFileSize && c.signedChange(p) {
			continue // signed by an operator key from the base (F59)
		}
		var how string
		switch {
		case was == nil:
			how = "This change adds it; it is not"
		case now == nil:
			how = "This change deletes it; it is"
		case !was.same(now):
			how = "This change modifies it; it differs from what is"
		case len(now.data) > sopsfile.MaxFileSize:
			how = "It is larger than 1 MiB, too large to compare with what is"
		default:
			continue
		}
		f := fail(CheckTrustFiles, p, "trust file changed: needs operator review. %s\nat %s.\n"+
			"Trust files are read from the base, never from the change being checked, so a change to one\n"+
			"cannot pass verify. The operator reviews it and merges it deliberately (F59).", how, c.baseRef)
		if others := c.otherChanges(); len(others) > 0 {
			f.Message += fmt.Sprintf("\nThis change also touches %s, which verify has not checked against the trust file\n"+
				"being changed. Change trust files in a change of their own, then the rest:", plural(len(others), "other file"))
			for i, o := range others {
				if i == maxListed {
					f.Message += fmt.Sprintf("\n  and %d more", len(others)-maxListed)
					break
				}
				f.Message += "\n  " + o
			}
		}
		return f
	}
	return nil
}

// maxListed is how many other files a trust-file failure lists.
const maxListed = 20

// otherChanges lists the files, other than trust files, that differ between the base and the
// change: added, deleted, or changed in content or kind (F59, a trust file changes alone).
func (c *checker) otherChanges() []string {
	var out []string
	seen := map[string]bool{}
	for _, t := range []*tree{c.base, c.tree} {
		for _, p := range t.paths {
			if seen[p] || isTrustFile(p) {
				continue
			}
			seen[p] = true
			was, now := c.base.files[p], c.tree.files[p]
			if was == nil || now == nil || !was.same(now) {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return out
}

// side is one minted secret on one side of the comparison.
type side struct {
	receiptPath string
	receipt     []byte
	rc          *receipt.Receipt
	file        *sopsfile.File // nil when the secret file is missing or does not parse
}

func (s *side) secretPath() string { return strings.TrimSuffix(s.receiptPath, receiptSuffix) }

// minted collects every receipt in a tree that parses, with its secret file, by identity. Receipts
// that do not parse are left out: in the change, an in-scope one has already failed `receipt`, and
// the base is not this run's to judge.
func minted(t *tree) map[[2]string][]*side {
	out := map[[2]string][]*side{}
	for _, p := range t.paths {
		e := t.get(p)
		if e == nil || !strings.HasSuffix(p, receiptSuffix) {
			continue
		}
		rc, err := receipt.Parse(e.data)
		if err != nil {
			continue
		}
		s := &side{receiptPath: p, receipt: e.data, rc: rc}
		if f := t.get(s.secretPath()); f != nil {
			s.file, _ = sopsfile.Parse(s.secretPath(), f.data)
		}
		id := [2]string{rc.MintedFor, rc.Name}
		out[id] = append(out[id], s)
	}
	return out
}

// rotation: with --base, compare every minted secret by identity (minted_for, name) and classify
// it per the data-model.md Change table, tried in order. Fails when a rotation: forbidden secret
// gets new content (F46), when recipient lines are rewritten for an unchanged set of recipients
// (F67), or when two files in the change share an identity (F14 check 7). Not narrowed by path
// arguments.
func (c *checker) checkRotation() *Failure {
	if c.base == nil {
		return nil
	}
	c.rotationRan = true
	was, now := minted(c.base), minted(c.tree)

	ids := make([][2]string, 0, len(now))
	for id := range now {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b [2]string) int { return strings.Compare(a[0]+"\x00"+a[1], b[0]+"\x00"+b[1]) })
	// Every identity is classified before a failure is reported, so that the summary printed with
	// a rotation failure is complete. Two receipts for one identity are reported first; otherwise
	// the first failure, in identity order, is the one reported.
	var changes []Change
	var first *Failure
	for _, id := range ids {
		if s := now[id]; len(s) > 1 {
			first = fail(CheckRotation, s[1].secretPath(), "%s for %s collides with %s: two receipts in this change have the same\n"+
				"minted_for and name. A host has one value per variable name, so only one can stay.",
				id[1], id[0], s[0].secretPath())
			break
		}
	}
	add := func(kind string, s *side, from string) {
		changes = append(changes, Change{Kind: kind, MintedFor: s.rc.MintedFor, Name: s.rc.Name,
			Service: s.rc.Service, Rotation: s.rc.Rotation, MintedBy: s.rc.MintedBy,
			Path: s.secretPath(), FromPath: from})
	}
	for _, id := range ids {
		n := now[id][0]
		bs := was[id]
		if len(bs) == 0 {
			add(KindAdded, n, "") // row 2
			continue
		}
		forbidden := false
		var same *side
		for _, b := range bs {
			forbidden = forbidden || b.rc.Rotation == receipt.RotationForbidden
			if same == nil && bytes.Equal(b.receipt, n.receipt) && b.file != nil && n.file != nil &&
				b.file.ContentHash == n.file.ContentHash {
				same = b
			}
		}
		if same == nil { // row 3
			if forbidden {
				f := fail(CheckRotation, n.secretPath(), "%s for %s is rotation: forbidden at %s, and this change gives it\n"+
					"new content. Changing it makes data encrypted with it unreadable. If this is deliberate, it\n"+
					"needs the operator's signed approval (F83, not yet available).", id[1], id[0], c.baseRef)
				if b := bs[0].secretPath(); b != n.secretPath() {
					f.Message += fmt.Sprintf("\nAt %s it is %s.", c.baseRef, b)
				}
				if first == nil {
					first = f
				}
			}
			add(KindRotated, n, bs[0].secretPath())
			if forbidden { // the base's setting is the one that protects it, whatever the new receipt says
				changes[len(changes)-1].Rotation = receipt.RotationForbidden
			}
			continue
		}
		sameSet := slices.Equal(same.file.RecipientSet, n.file.RecipientSet)
		switch {
		case sameSet && same.file.RecipientLinesHash != n.file.RecipientLinesHash: // row 4
			if first == nil {
				first = fail(CheckRotation, n.secretPath(), "has the same content and the same recipients as at %s, but its recipient\n"+
					"lines were rewritten. Recipient lines change only when the set of recipients changes\n"+
					"(F67); no tool that re-keys does this, and a broken line would only be found at deploy time.", c.baseRef)
			}
		case same.secretPath() != n.secretPath(): // row 5
			add(KindMoved, n, same.secretPath())
		case !sameSet: // row 6
			add(KindRekeyed, n, same.secretPath())
		}
		// row 7: unchanged
	}
	for id, bs := range was {
		if len(now[id]) == 0 { // row 1
			b := bs[0]
			ch := Change{Kind: KindDeleted, MintedFor: b.rc.MintedFor, Name: b.rc.Name,
				Service: b.rc.Service, Rotation: b.rc.Rotation, MintedBy: b.rc.MintedBy, FromPath: b.secretPath()}
			for _, o := range bs { // forbidden if any receipt for it at the base says so, as for row 3
				if o.rc.Rotation == receipt.RotationForbidden {
					ch.Rotation = receipt.RotationForbidden
				}
			}
			changes = append(changes, ch)
		}
	}
	c.changes = sortChanges(changes)
	return first
}

// sortChanges orders the summary as the verify-cli contract says: deleted forbidden secrets
// first, then added, rotated, re-keyed, moved and deleted, each by host then name. The result is
// never nil, so that "no changes" and "not compared" stay distinct.
func sortChanges(cs []Change) []Change {
	rank := func(ch Change) int {
		if ch.Kind == KindDeleted && ch.Rotation == receipt.RotationForbidden {
			return 0
		}
		return 1 + slices.Index([]string{KindAdded, KindRotated, KindRekeyed, KindMoved, KindDeleted}, ch.Kind)
	}
	slices.SortStableFunc(cs, func(a, b Change) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		if d := strings.Compare(a.MintedFor, b.MintedFor); d != 0 {
			return d
		}
		return strings.Compare(a.Name, b.Name)
	})
	if cs == nil {
		cs = []Change{}
	}
	return cs
}
