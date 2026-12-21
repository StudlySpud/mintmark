package ledger

import (
	"fmt"
	"github.com/StudlySpud/mintmark/internal/runbook"
	"slices"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/repopath"
)

// Secret is one verified secret file as the ledger rules see it (research R9).
type Secret struct {
	Kind          string // KindMinted or KindSealed
	Name          string // minted
	MintedFor     string // minted
	Service       string // minted
	Rotation      string // minted
	Path          string
	ContentSHA256 string
	SignedAt      time.Time
	Variables     []string // the names it defines (a sealed dotenv file's, or a minted file's one)
	Approval      *Approval
}

// Identity is the secret's ledger key.
func (s *Secret) Identity() string {
	if s.Kind == KindMinted {
		return s.Name
	}
	return s.Path
}

// Approval is a verified approval beside the secret's file (F83): signed by a pinned operator key
// (render's verify step checked that), naming an identity and one change.
type Approval struct {
	File       string // the .accept file
	MintedFor  string // minted identity
	Name       string
	Path       string // sealed identity
	FromSHA256 string
	ToSHA256   string
	Reason     string
}

// What a render reports for each secret.
const (
	ReportNew       = "new"
	ReportUnchanged = "unchanged"
	ReportMoved     = "moved"
	ReportResigned  = "re-signed" // same content, the receipt or seal's other details changed
	ReportRotated   = "rotated"
	ReportApproved  = "rotated (approved)"
	ReportByHand    = "accepted by hand"
)

// Refusal is why the ledger refuses a secret: what rule, and the ways through.
type Refusal struct {
	Identity string
	Path     string
	Rule     string // forbidden, rollback, forbidden-to-allowed, forbidden-name
	Detail   string
	// ByHand reports whether mintmark ledger accept can pass it.
	ByHand bool
	// Approvable reports whether a signed approval can pass it.
	Approvable bool
	From, To   string // content hashes: what the ledger holds, what came
}

func (r *Refusal) Error() string { return r.Detail }

// Judge applies the ledger's rules to s, deployed at at, and on success records it in l and
// says how it differs from what was there. On a refusal l is unchanged. A pending acceptance by
// hand that passes s is used up. others are the identities of every secret in this render's
// scope, so that a sealed file defining a name that a forbidden minted secret still holds is
// caught (the name moved out of its minted file).
func (l *Ledger) Judge(s Secret, at time.Time, inScope func(kind, identity string) bool) (string, *Refusal) {
	var before string
	if old := l.find(s.Kind, s.Identity()); old != nil && old.Status != StatusRetired {
		before = old.ContentSHA256
	}
	status, r := l.judge(s, at, inScope)
	if r == nil && before != s.ContentSHA256 {
		// The identity's content changed, by whatever route: an acceptance by hand made for the
		// content it held before no longer applies, and must not pass a later change (review M1).
		l.AcceptedByHand = slices.DeleteFunc(l.AcceptedByHand, func(p Pending) bool { return p.Identity == s.Identity() })
	}
	return status, r
}

func (l *Ledger) judge(s Secret, at time.Time, inScope func(kind, identity string) bool) (string, *Refusal) {
	id := s.Identity()
	old := l.find(s.Kind, id)
	e := Entry{Kind: s.Kind, Path: s.Path, ContentSHA256: s.ContentSHA256, SignedAt: s.SignedAt, NewestSignedAt: s.SignedAt,
		Status: StatusPresent, ChangedAt: at, How: HowDeployed}
	if s.Kind == KindMinted {
		e.Name, e.MintedFor, e.Service, e.Rotation = s.Name, s.MintedFor, s.Service, s.Rotation
	}
	byHand, r := l.nameHeld(s, inScope)
	if r != nil {
		return "", r
	}
	if old == nil || old.Status == StatusRetired {
		if byHand {
			e.How = HowByHand
			l.Put(e)
			return ReportByHand, nil
		}
		l.Put(e)
		return ReportNew, nil
	}
	if old.NewestSignedAt.After(e.NewestSignedAt) {
		e.NewestSignedAt = old.NewestSignedAt
	}
	refuse := func(rule string, approvable, byHand bool, format string, a ...any) *Refusal {
		return &Refusal{Identity: id, Path: s.Path, Rule: rule, Approvable: approvable, ByHand: byHand,
			From: old.ContentSHA256, To: s.ContentSHA256, Detail: fmt.Sprintf(format, a...)}
	}
	// Forbidden never becomes allowed, whatever an approval says (F46, #26); only the operator at
	// the host can pass it, by hand.
	if old.Kind == KindMinted && old.Rotation == receipt.RotationForbidden && s.Rotation == receipt.RotationAllowed {
		if l.takePending(id, old.ContentSHA256, s.ContentSHA256) {
			e.How = HowByHand
			l.Put(e)
			return ReportByHand, nil
		}
		return "", refuse("forbidden-to-allowed", false, true,
			"%s was deployed as rotation: forbidden, and its receipt now says rotation: allowed: a forbidden secret never becomes allowed. Mint it again as forbidden, or accept it by hand on this host", id)
	}
	if old.ContentSHA256 == s.ContentSHA256 {
		e.SignedAt, e.How = old.SignedAt, old.How
		status := ReportUnchanged
		switch {
		case old.Path != s.Path:
			status = ReportMoved
		case old.MintedFor != e.MintedFor || old.Service != e.Service || old.Rotation != e.Rotation:
			status = ReportResigned
		}
		switch {
		case status != ReportUnchanged:
			e.ChangedAt = at
		case old.Status != StatusPresent: // back after being gone, as it was
			e = *old
			e.Status, e.ChangedAt = StatusPresent, at
		default:
			e = *old
		}
		l.Put(e)
		return status, nil
	}
	// The content differs.
	var rule, why string
	switch {
	case s.SignedAt.Before(old.NewestSignedAt):
		rule = "rollback"
		why = fmt.Sprintf("%s brings content signed at %s, older than the newest this host has deployed for it (%s): a rollback",
			id, s.SignedAt.UTC().Format(timeLayout), old.NewestSignedAt.UTC().Format(timeLayout))
	case old.Kind == KindMinted && old.Rotation == receipt.RotationForbidden:
		rule = "forbidden"
		why = fmt.Sprintf("%s is rotation: forbidden and this deploy brings different content: the data it protects would become unreadable", id)
	}
	if rule == "" {
		l.Put(e)
		return ReportRotated, nil
	}
	if a := s.Approval; a != nil && approvalMatches(a, old, s) {
		e.How = HowApproval
		l.Put(e)
		return ReportApproved, nil
	}
	if l.takePending(id, old.ContentSHA256, s.ContentSHA256) {
		e.How = HowByHand
		l.Put(e)
		return ReportByHand, nil
	}
	if a := s.Approval; a != nil {
		why += fmt.Sprintf("; its approval %s is for another change", a.File)
	}
	return "", refuse(rule, true, true, "%s", why)
}

// approvalMatches: the approval names the entry's identity (for a minted secret the entry's own
// minted_for and the name, so a secret moved to this host keeps needing the original host's
// approval, research R9) and exactly this change of content.
func approvalMatches(a *Approval, old *Entry, s Secret) bool {
	if a.FromSHA256 != old.ContentSHA256 || a.ToSHA256 != s.ContentSHA256 {
		return false
	}
	if old.Kind == KindMinted {
		return a.Path == "" && a.MintedFor == old.MintedFor && a.Name == old.Name
	}
	return a.Path == old.Path && a.Name == "" && a.MintedFor == ""
}

// nameHeld refuses a sealed file that defines a name a forbidden minted secret still holds on this
// host while that secret is not deployed in this render: it would replace the forbidden value
// without an approval. Retiring the name (a deletion approval) frees it.
func (l *Ledger) nameHeld(s Secret, inScope func(kind, identity string) bool) (byHand bool, r *Refusal) {
	if s.Kind != KindSealed {
		return false, nil
	}
	for _, n := range s.Variables {
		e := l.Minted(n)
		if e == nil || e.Status == StatusRetired || e.Rotation != receipt.RotationForbidden || inScope(KindMinted, n) {
			continue
		}
		if l.takePending(n, e.ContentSHA256, s.ContentSHA256) {
			byHand = true
			continue
		}
		return false, &Refusal{Identity: n, Path: s.Path, Rule: "forbidden-name", ByHand: true, From: e.ContentSHA256, To: s.ContentSHA256,
			Detail: fmt.Sprintf("%s defines %s, which this host deployed as a rotation: forbidden secret (%s): a hand-written file cannot take over a forbidden secret's name. Retire the name with a deletion approval, or accept it by hand on this host",
				s.Path, n, e.Path)}
	}
	return byHand, nil
}

// takePending uses up a pending acceptance by hand for identity and exactly this change.
func (l *Ledger) takePending(identity, from, to string) bool {
	i := slices.IndexFunc(l.AcceptedByHand, func(p Pending) bool {
		return p.Identity == identity && p.FromSHA256 == from && p.ToSHA256 == to
	})
	if i < 0 {
		return false
	}
	l.AcceptedByHand = slices.Delete(l.AcceptedByHand, i, i+1)
	return true
}

// Hint says the ways through a refusal, for the operator. scope is the refused render's own
// --dir, --service and --include, which ledger accept needs too.
func (r *Refusal) Hint(scope string) string {
	var ways []string
	if r.Approvable {
		ways = append(ways, "on the operator's workstation: mintmark accept "+repopath.ShellQuote(r.Path)+", and commit the approval beside the file")
	}
	if r.ByHand {
		ways = append(ways, "break glass, on this host, as the deploy user: mintmark ledger accept "+scope+repopath.ShellQuote(r.Identity)+", then deploy again")
	}
	return "the ledger holds " + r.From + ", this deploy brings " + r.To + ".\nIf this is deliberate: " + strings.Join(ways, ";\nor ") + ".\n" + runbook.See(runbook.ADeployWasRefused)
}
