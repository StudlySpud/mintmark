package verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/StudlySpud/mintmark/internal/repopath"
	"github.com/StudlySpud/mintmark/internal/runbook"
	"path"
	"slices"
	"strings"

	"github.com/StudlySpud/mintmark/internal/deletion"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/rotation"
	"github.com/StudlySpud/mintmark/internal/seal"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
)

// Change kinds (data-model.md Change).
const (
	KindAdded   = "added"
	KindRotated = "rotated"
	KindRekeyed = "rekeyed"
	KindMoved   = "moved"
	KindDeleted = "deleted"
	KindChanged = "changed" // a sealed file with new content and a valid seal
	// KindDeletedApproved is a deleted rotation: forbidden secret with its deletion approval.
	KindDeletedApproved = "deleted_approved"
	// KindVouched is a receipt replaced at its path by the operator's minted-file seal for the
	// same secret and content (#28): neither a rotation nor a deletion.
	KindVouched = "vouched"
)

// ApprovalRef is what the summary shows of the approval that let a change through (F83).
type ApprovalRef struct {
	Reason     string `json:"reason"`
	AcceptedBy string `json:"accepted_by"`
	AcceptedAt string `json:"accepted_at"`
}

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
	// Sealed is a hand-written sealed file, known by path: MintedFor, Name, Service, Rotation and
	// MintedBy are empty.
	Sealed   bool         `json:"sealed"`
	Approval *ApprovalRef `json:"approval"` // the approval a forbidden change passed with; nil otherwise
}

// isTrustFile reports whether p is a trust file: .sops.yaml or anything under .mintmark/ (FR-011),
// except the deletion approvals' folder: a deletion approval is added with the change that
// deletes its secret, signed by an operator key from the base, as an approval is (R10).
func isTrustFile(p string) bool {
	return p == ".sops.yaml" || (strings.HasPrefix(p, ".mintmark/") && !strings.HasPrefix(p, deletion.Dir+"/"))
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
			c.signedTrust = append(c.signedTrust, p) // signed by an operator key from the base
			continue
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
			"cannot pass verify. The operator reviews it and merges it deliberately.\n%s", how, c.baseRef, trustFileRunbook(p))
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
	receipt     []byte // the receipt's bytes, or the minted-file seal's
	rc          *receipt.Receipt
	file        *sopsfile.File // nil when the secret file is missing or does not parse
	vouched     *seal.Minted   // a minted-file seal standing for the receipt; nil for a receipt
}

// sameRecord reports whether a and b are the same receipt, or the same minted-file seal (re-signing
// one changes only its signer).
func sameRecord(a, b *side) bool {
	switch {
	case a.vouched == nil && b.vouched == nil:
		return bytes.Equal(a.receipt, b.receipt)
	case a.vouched != nil && b.vouched != nil:
		return seal.SameRecord(a.vouched, b.vouched)
	}
	return false
}

func (s *side) secretPath() string { return strings.TrimSuffix(s.receiptPath, receiptSuffix) }

// minted collects every receipt in a tree that parses, with its secret file, by identity. Receipts
// that do not parse are left out: in the change, an in-scope one has already failed `receipt`, and
// the base is not this run's to judge.
func minted(t *tree) map[[2]string][]*side {
	out := map[[2]string][]*side{}
	for _, p := range t.paths {
		e := t.get(p)
		if e == nil {
			continue
		}
		var s *side
		switch {
		case strings.HasSuffix(p, receiptSuffix):
			rc, err := receipt.Parse(e.data)
			if err != nil {
				continue
			}
			s = &side{receiptPath: p, receipt: e.data, rc: rc}
		case strings.HasSuffix(p, sealSuffix) && seal.IsMinted(e.data):
			m, err := seal.ParseMinted(e.data)
			if err != nil {
				continue
			}
			s = &side{receiptPath: strings.TrimSuffix(p, sealSuffix) + receiptSuffix, receipt: e.data,
				rc: &receipt.Receipt{Fields: m.Receipt()}, vouched: m}
		default:
			continue
		}
		rc := s.rc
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
	// A secret new in the change may replace one that is gone from it: the shared rule of
	// internal/rotation (F46, F47). The pair is judged as one secret, by row 3.
	repl := rotation.Replacements(rotationSecrets(was), rotationSecrets(now))
	replaced := map[[2]string]bool{}
	for _, id := range ids {
		n := now[id][0]
		bs := was[id]
		if len(bs) == 0 {
			if old, ok := repl[rotation.ID{MintedFor: id[0], Name: id[1]}]; ok {
				oid := [2]string{old.MintedFor, old.Name}
				replaced[oid] = true
				bs = was[oid]
			}
		}
		if n.vouched != nil {
			if b := receiptAt(bs, n.receiptPath); b != nil {
				// The operator vouches for the file in place of its receipt: it must stand for
				// exactly that receipt, so a forbidden secret stays what it was (#28).
				if f := c.vouchedFor(b, n); f != nil {
					if first == nil {
						first = f
					}
				} else {
					add(KindVouched, n, b.secretPath())
					changes[len(changes)-1].Approval = &ApprovalRef{AcceptedBy: n.vouched.SealedBy,
						AcceptedAt: n.vouched.SealedAt.UTC().Format(receipt.TimeLayout)}
				}
				continue
			}
			if !vouchedAtBase(bs, n) {
				// Anything else would pass a value the minter never generated as minted: a new
				// file, new content, or a move and a vouch in one change (phase 8 review M1).
				if first == nil {
					first = fail(CheckRotation, n.secretPath(), "has a minted-file seal that replaces no receipt: at %s there is neither a receipt at\n"+
						"this path for %s of %s nor this same minted-file seal. A minted-file seal only replaces an\n"+
						"existing receipt, in place: mint the secret, or seal a hand-written file with mintmark seal.", c.baseRef, id[1], id[0])
				}
				continue
			}
		}
		if len(bs) == 0 {
			add(KindAdded, n, "") // row 2
			continue
		}
		forbidden := false
		var same *side
		for _, b := range bs {
			forbidden = forbidden || b.rc.Rotation == receipt.RotationForbidden
			if same == nil && sameRecord(b, n) && b.file != nil && n.file != nil &&
				b.file.ContentHash == n.file.ContentHash {
				same = b
			}
		}
		if same == nil { // row 3
			older, f := c.notNewer(id, bs, n)
			if f != nil && first == nil {
				first = f
			}
			approved := older
			if forbidden {
				var f *Failure
				if n.rc.Rotation != receipt.RotationForbidden { // no approval can pass it, so say so first
					f = c.forbiddenDowngrade(id, n)
				} else {
					var fa *ApprovalRef
					fa, f = c.forbiddenChange(id, bs[0], n)
					if fa != nil {
						approved = fa
					}
				}
				if f != nil && first == nil {
					first = f
				}
			}
			add(KindRotated, n, bs[0].secretPath())
			changes[len(changes)-1].Approval = approved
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
					"; no tool that re-keys does this, and a broken line would only be found at deploy time.", c.baseRef)
			}
		case same.secretPath() != n.secretPath(): // row 5
			add(KindMoved, n, same.secretPath())
		case !sameSet: // row 6
			add(KindRekeyed, n, same.secretPath())
		}
		// row 7: unchanged
	}
	for id, bs := range was {
		if len(now[id]) == 0 && !replaced[id] { // row 1
			b := bs[0]
			ch := Change{Kind: KindDeleted, MintedFor: b.rc.MintedFor, Name: b.rc.Name,
				Service: b.rc.Service, Rotation: b.rc.Rotation, MintedBy: b.rc.MintedBy, FromPath: b.secretPath()}
			for _, o := range bs { // forbidden if any receipt for it at the base says so, as for row 3
				if o.rc.Rotation == receipt.RotationForbidden {
					ch.Rotation = receipt.RotationForbidden
				}
			}
			if ch.Rotation == receipt.RotationForbidden {
				// Deleting a forbidden secret makes the data it protects unreadable: it needs the
				// operator's signed deletion approval (F47, #27), which also retires the name on hosts.
				ref, f := c.deletionFor(b)
				if f != nil && first == nil {
					first = f
				}
				if ref != nil {
					ch.Kind, ch.Approval = KindDeletedApproved, ref
				}
			}
			changes = append(changes, ch)
		}
	}
	c.changes = sortChanges(append(changes, c.sealedChanges()...))
	return first
}

// receiptAt returns the base receipt (not a minted-file seal) for the secret at receiptPath, or nil.
func receiptAt(bs []*side, receiptPath string) *side {
	for _, b := range bs {
		if b.vouched == nil && b.receiptPath == receiptPath {
			return b
		}
	}
	return nil
}

// vouchedAtBase reports whether the base holds n's minted-file seal already, the same record
// (moved, re-keyed or re-signed since): then n is judged as any minted secret.
func vouchedAtBase(bs []*side, n *side) bool {
	for _, b := range bs {
		if b.vouched != nil && seal.SameRecord(b.vouched, n.vouched) {
			return true
		}
	}
	return false
}

// vouchedFor checks that the minted-file seal n stands for the base receipt b it replaces: the
// same name, service, host, rotation, minted_at, minter and content, and that receipt's bytes.
func (c *checker) vouchedFor(b, n *side) *Failure {
	r, m := b.rc, n.vouched
	var diff []string
	for _, d := range []struct {
		key  string
		a, b string
	}{
		{"name", r.Name, m.Name}, {"service", r.Service, m.Service}, {"minted_for", r.MintedFor, m.MintedFor},
		{"rotation", r.Rotation, m.Rotation}, {"minted_by", r.MintedBy, m.MintedBy},
		{"minted_at", r.MintedAt.UTC().Format(receipt.TimeLayout), m.MintedAt.UTC().Format(receipt.TimeLayout)},
		{"content_sha256", r.ContentSHA256, m.ContentSHA256},
		{"receipt_sha256", sha256Hex(b.receipt), m.ReceiptSHA256},
	} {
		if d.a != d.b {
			diff = append(diff, fmt.Sprintf("%s is %s, the receipt's at %s %s", d.key, d.b, c.baseRef, d.a))
		}
	}
	if len(diff) == 0 {
		return nil
	}
	return fail(CheckRotation, n.secretPath(), "has a minted-file seal that does not stand for the receipt it replaces: %s.\n"+
		"A minted-file seal keeps the receipt's secret exactly as it was: run mintmark seal --minted on the\n"+
		"file as it is at %s, with its receipt.", strings.Join(diff, "; "), c.baseRef)
}

// deletionFor finds the deletion approval for the forbidden secret b, deleted in this change: at
// its derived path, naming its minted_for and name and its content hash at the base.
func (c *checker) deletionFor(b *side) (*ApprovalRef, *Failure) {
	p := deletion.PathFor(b.rc.MintedFor, b.rc.Name)
	head := fmt.Sprintf("deletes %s for %s, which is rotation: forbidden: the data it protects becomes unreadable.", b.rc.Name, b.rc.MintedFor)
	d := c.deletions[p]
	if d == nil {
		return nil, fail(CheckRotation, b.secretPath(), "%s\nIf this is deliberate, the operator approves the deletion: run mintmark accept %s\nagainst %s, and commit %s with this change.\n%s", head, repopath.ShellQuote(b.secretPath()), c.baseRef, p, runbook.See(runbook.DeletingForbidden))
	}
	var hash string
	if b.file != nil {
		hash = b.file.ContentHash
	}
	if d.DeletedSHA256 != hash {
		return nil, fail(CheckRotation, b.secretPath(), "%s\nIts deletion approval %s does not match: its deleted_sha256 is %s, the file's at %s is %s.\n"+
			"Run mintmark accept %s against %s again, which replaces it.", head, p, d.DeletedSHA256, c.baseRef, orNone(hash), repopath.ShellQuote(b.secretPath()), c.baseRef)
	}
	return &ApprovalRef{Reason: d.Reason, AcceptedBy: d.AcceptedBy, AcceptedAt: d.AcceptedAt.UTC().Format(receipt.TimeLayout)}, nil
}

// notNewer fails new content whose receipt was minted before a receipt it replaces: an older
// file and receipt put back, which is how a value replayed from the repository's history arrives
// (a proxy answering a mint with an old genuine pair). A deliberate rollback passes with the
// operator's signed approval for exactly that change, which the host's ledger also requires (F46,
// F73, F83; phase 3 re-review J1). The same second passes: minted_at has whole seconds, and two
// mints can share one.
func (c *checker) notNewer(id [2]string, bs []*side, n *side) (*ApprovalRef, *Failure) {
	for _, b := range bs {
		if !n.rc.MintedAt.Before(b.rc.MintedAt) {
			continue
		}
		head := fmt.Sprintf("%s for %s: its new receipt was minted at %s, before the one it replaces\n"+
			"at %s (%s, minted %s). An older file put back may be a value replayed from the\n"+
			"repository's history.", id[1], id[0], n.rc.MintedAt.UTC().Format(receipt.TimeLayout), c.baseRef,
			b.secretPath(), b.rc.MintedAt.UTC().Format(receipt.TimeLayout))
		a, f := c.approvalFor(id, b, n, head)
		if f != nil {
			return nil, f
		}
		return a, nil
	}
	return nil, nil
}

// approvalFor finds the operator's approval for exactly this change of id from b to n (F83), or
// fails after head saying what to run.
func (c *checker) approvalFor(id [2]string, b, n *side, head string) (*ApprovalRef, *Failure) {
	a := c.approvals[n.secretPath()+acceptSuffix]
	if a == nil {
		return nil, fail(CheckRotation, n.secretPath(), "%s\nIf this is deliberate, the operator approves it: run mintmark accept %s against\n"+
			"%s, and commit %s%s with this change.\n%s", head, repopath.ShellQuote(n.secretPath()), c.baseRef, n.secretPath(), acceptSuffix, runbook.See(runbook.ApprovingRotation))
	}
	var from, to string
	if b.file != nil {
		from = b.file.ContentHash
	}
	if n.file != nil {
		to = n.file.ContentHash
	}
	for _, m := range []struct{ field, got, want string }{
		{"minted_for", a.MintedFor, id[0]},
		{"name", a.Name, id[1]},
		{"from_sha256", a.FromSHA256, from},
		{"to_sha256", a.ToSHA256, to},
	} {
		if m.got != m.want {
			return nil, fail(CheckRotation, n.secretPath(), "%s\nIts approval %s%s does not match this change: its %s is %s, the change's is %s.\n"+
				"An approval covers exactly one change. If this change is deliberate, run mintmark accept %s\n"+
				"against %s again, which replaces it.\n%s", head, n.secretPath(), acceptSuffix, m.field, m.got, orNone(m.want), repopath.ShellQuote(n.secretPath()), c.baseRef, runbook.See(runbook.ApprovingRotation))
		}
	}
	return &ApprovalRef{Reason: a.Reason, AcceptedBy: a.AcceptedBy, AcceptedAt: a.AcceptedAt.UTC().Format(receipt.TimeLayout)}, nil
}

// rotationSecrets lists the sides of one comparison for the shared replacement rule.
func rotationSecrets(m map[[2]string][]*side) []rotation.Secret {
	var out []rotation.Secret
	for id, ss := range m {
		for _, s := range ss {
			out = append(out, rotation.Secret{ID: rotation.ID{MintedFor: id[0], Name: id[1]},
				Service: s.rc.Service, Rotation: s.rc.Rotation, Path: s.secretPath()})
		}
	}
	return out
}

// forbiddenDowngrade fails a forbidden secret's new content whose receipt says rotation:
// allowed, approved or not: a forbidden secret stays forbidden after a rotation (F46).
func (c *checker) forbiddenDowngrade(id [2]string, n *side) *Failure {
	return fail(CheckRotation, n.secretPath(), "%s for %s is rotation: forbidden at %s, and its new receipt says rotation: %s.\n"+
		"A forbidden secret stays forbidden after a rotation: what it protects still depends on it,\n"+
		"and an allowed one could later be replaced with no approval. Mint the replacement with\n"+
		"\"rotation\": \"forbidden\".", id[1], id[0], c.baseRef, n.rc.Rotation)
}

// forbiddenChange decides a rotation: forbidden secret given new content (F46, F83, research R12):
// it passes only with an approval beside the new file whose minted_for, name, from_sha256 (the
// base's content hash) and to_sha256 (the change's) all match. Each mismatch is named.
func (c *checker) forbiddenChange(id [2]string, b, n *side) (*ApprovalRef, *Failure) {
	head := fmt.Sprintf("%s for %s is rotation: forbidden at %s, and this change gives it\n"+
		"new content. Changing it makes data encrypted with it unreadable.", id[1], id[0], c.baseRef)
	if bp := b.secretPath(); bp != n.secretPath() {
		head += fmt.Sprintf(" At %s it is %s.", c.baseRef, bp)
	}
	if b.rc.MintedFor != id[0] {
		head += fmt.Sprintf(" This change replaces %s for %s, deleted in it.", b.rc.Name, b.rc.MintedFor)
	}
	return c.approvalFor(id, b, n, head)
}

// trustFileRunbook names the runbook for a change to the trust file at p.
func trustFileRunbook(p string) string {
	switch path.Base(p) {
	case "allowed_signers":
		return runbook.See(runbook.FirstSetup, runbook.ReplacingSigningKey)
	case "operator_signers":
		return runbook.See(runbook.FirstSetup, runbook.AddingOrRetiringOperator)
	}
	return runbook.See(runbook.FirstSetup)
}

func orNone(s string) string {
	if s == "" {
		return "unknown (the file does not parse)"
	}
	return s
}

// sealedSide is a sealed file on one side of the comparison.
type sealedSide struct {
	hash  string
	rcpts []string
	data  []byte // the whole file, for a format whose hash covers its recipients
}

// sameContent reports whether two sealed files, at paths p and q, hold the same content: the
// same hash, or, for a format whose seal covers the whole file, the same file in every part but
// its recipients, so a re-key or a move that re-keyed is not reported as new content.
func sameContent(p string, a sealedSide, q string, b sealedSide) bool {
	if a.hash == b.hash {
		return true
	}
	return a.data != nil && b.data != nil && sopsfile.FormatFor(p) == sopsfile.FormatFor(q) &&
		sopsfile.SameExceptRecipients(q, a.data, b.data)
}

// sealedFiles reads every sealed file in a tree that parses, by path, never decrypting (F72).
func sealedFiles(t *tree) map[string]sealedSide {
	out := map[string]sealedSide{}
	for _, p := range t.paths {
		if !strings.HasSuffix(p, sealSuffix) || t.get(p) == nil || seal.IsMinted(t.get(p).data) { // minted: see minted()
			continue
		}
		secret := strings.TrimSuffix(p, sealSuffix)
		e := t.get(secret)
		if e == nil || e.format == sopsfile.NotSOPS {
			continue
		}
		if isDotenvName(secret) {
			if f, err := sopsfile.ParseSealed(secret, e.data); err == nil {
				out[secret] = sealedSide{f.ContentHash, f.RecipientSet, nil}
			}
		} else if m, err := sopsfile.Metadata(secret, e.data); err == nil {
			out[secret] = sealedSide{m.ContentHash, m.RecipientSet, e.data}
		}
	}
	return out
}

// sealedChanges compares sealed files by path: added, changed (new content), re-keyed (new
// recipients), moved (the same content at a new path, gone from the old one) and deleted.
// Their seals were checked already; nothing here fails.
func (c *checker) sealedChanges() []Change {
	was, now := sealedFiles(c.base), sealedFiles(c.tree)
	var out []Change
	gone := map[string]bool{}
	for p := range was {
		if _, ok := now[p]; !ok {
			gone[p] = true
		}
	}
	for _, p := range sortedKeys(now) {
		n := now[p]
		b, ok := was[p]
		switch {
		case !ok:
			from := ""
			for _, q := range sortedKeys(gone) {
				if sameContent(q, was[q], p, n) {
					from = q
					break
				}
			}
			if from != "" {
				delete(gone, from)
				out = append(out, Change{Kind: KindMoved, Path: p, FromPath: from, Sealed: true})
			} else {
				out = append(out, Change{Kind: KindAdded, Path: p, Sealed: true})
			}
		case !sameContent(p, b, p, n):
			out = append(out, Change{Kind: KindChanged, Path: p, FromPath: p, Sealed: true})
		case !slices.Equal(b.rcpts, n.rcpts) || b.hash != n.hash:
			out = append(out, Change{Kind: KindRekeyed, Path: p, FromPath: p, Sealed: true})
		}
	}
	for _, q := range sortedKeys(gone) {
		out = append(out, Change{Kind: KindDeleted, FromPath: q, Sealed: true})
	}
	return out
}

// sortChanges orders the summary as the verify-cli contract says: deleted forbidden secrets
// first, then added, rotated, re-keyed, moved and deleted, each by host then name. The result is
// never nil, so that "no changes" and "not compared" stay distinct.
func sortChanges(cs []Change) []Change {
	rank := func(ch Change) int {
		switch {
		case ch.Approval != nil:
			return -1
		case ch.Kind == KindDeleted && ch.Rotation == receipt.RotationForbidden:
			return 0
		case ch.Kind == KindChanged:
			ch.Kind = KindRotated
		}
		return 1 + slices.Index([]string{KindAdded, KindRotated, KindRekeyed, KindMoved, KindDeleted}, ch.Kind)
	}
	slices.SortStableFunc(cs, func(a, b Change) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		if a.Sealed != b.Sealed { // minted secrets before sealed files of the same kind
			if a.Sealed {
				return 1
			}
			return -1
		}
		if a.Sealed {
			return strings.Compare(a.Path+a.FromPath, b.Path+b.FromPath)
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

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
