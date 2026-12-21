package ledger

import (
	"strings"
	"testing"
	"time"
)

var (
	tA   = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	tB   = tA.Add(time.Hour)
	tC   = tA.Add(2 * time.Hour)
	now  = tA.Add(24 * time.Hour)
	hA   = strings.Repeat("a", 64)
	hB   = strings.Repeat("b", 64)
	hC   = strings.Repeat("c", 64)
	none = func(string, string) bool { return false }
)

func minted(rot, h string, at time.Time) Secret {
	return Secret{Kind: KindMinted, Name: "MYAPP_DATA_KEY", MintedFor: "app-host-01", Service: "myapp", Rotation: rot,
		Path: "hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops", ContentSHA256: h, SignedAt: at, Variables: []string{"MYAPP_DATA_KEY"}}
}

func sealedFile(h string, at time.Time, names ...string) Secret {
	return Secret{Kind: KindSealed, Path: "hosts/app-host-01/.env.sops", ContentSHA256: h, SignedAt: at, Variables: names}
}

func approve(s Secret, from string) Secret {
	a := &Approval{File: s.Path + ".accept", FromSHA256: from, ToSHA256: s.ContentSHA256}
	if s.Kind == KindMinted {
		a.MintedFor, a.Name = "app-host-01", s.Name
	} else {
		a.Path = s.Path
	}
	s.Approval = a
	return s
}

// deployed is a ledger that has deployed s.
func deployed(t *testing.T, s Secret) *Ledger {
	t.Helper()
	l := &Ledger{Entries: []Entry{}, AcceptedByHand: []Pending{}}
	if st, r := l.Judge(s, tA, none); r != nil || st != ReportNew {
		t.Fatalf("first deploy: %q %v", st, r)
	}
	return l
}

func judge(t *testing.T, l *Ledger, s Secret) (string, *Refusal) {
	t.Helper()
	before := string(l.Marshal())
	st, r := l.Judge(s, now, none)
	if r != nil && string(l.Marshal()) != before {
		t.Fatal("a refusal changed the ledger")
	}
	return st, r
}

func wantRefused(t *testing.T, r *Refusal, rule string) {
	t.Helper()
	if r == nil || r.Rule != rule {
		t.Fatalf("want refused by %s, got %v", rule, r)
	}
}

// TestRules_US3: the ledger's refusals (US3 AC1 to AC5, #26, research R9) and what passes.
func TestRules_US3(t *testing.T) {
	t.Run("AC1 forbidden change refused, approval passes", func(t *testing.T) {
		l := deployed(t, minted("forbidden", hA, tA))
		_, r := judge(t, l, minted("forbidden", hB, tB))
		wantRefused(t, r, "forbidden")
		if !r.Approvable || !r.ByHand || r.From != hA || r.To != hB || !strings.Contains(r.Hint(""), "mintmark accept") || !strings.Contains(r.Hint(""), `"A deploy was refused"`) ||
			!strings.Contains(r.Hint("--dir hosts/h --service myapp "), "mintmark ledger accept --dir hosts/h --service myapp ") {
			t.Errorf("refusal %+v hint %q", r, r.Hint("--dir hosts/h --service myapp "))
		}
		st, r := judge(t, l, approve(minted("forbidden", hB, tB), hA))
		if r != nil || st != ReportApproved || l.Minted("MYAPP_DATA_KEY").How != HowApproval {
			t.Fatalf("approved: %q %v", st, r)
		}
	})
	t.Run("AC2 moved then re-minted under a new minted_for", func(t *testing.T) {
		l := deployed(t, minted("forbidden", hA, tA))
		s := minted("forbidden", hB, tB)
		s.MintedFor, s.Path = "app-host-02", "hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops"
		_, r := judge(t, l, s)
		wantRefused(t, r, "forbidden")
		// An approval naming the new minted_for does not match: the entry's identity is the original.
		a := approve(s, hA)
		a.Approval.MintedFor = "app-host-02"
		_, r = judge(t, l, a)
		wantRefused(t, r, "forbidden")
		if st, r := judge(t, l, approve(s, hA)); r != nil || st != ReportApproved {
			t.Fatalf("approval naming the original minted_for: %q %v", st, r)
		}
	})
	t.Run("AC3 forbidden to allowed refused even with an approval", func(t *testing.T) {
		l := deployed(t, minted("forbidden", hA, tA))
		_, r := judge(t, l, approve(minted("allowed", hB, tB), hA))
		wantRefused(t, r, "forbidden-to-allowed")
		if r.Approvable || !r.ByHand {
			t.Errorf("refusal %+v", r)
		}
		// Same content, the receipt now saying allowed: refused too (phase 5 review I1).
		_, r = judge(t, l, minted("allowed", hA, tB))
		wantRefused(t, r, "forbidden-to-allowed")
	})
	t.Run("AC4 rollback refused, approval passes", func(t *testing.T) {
		l := deployed(t, minted("allowed", hB, tB))
		_, r := judge(t, l, minted("allowed", hA, tA))
		wantRefused(t, r, "rollback")
		if st, r := judge(t, l, approve(minted("allowed", hA, tA), hB)); r != nil || st != ReportApproved {
			t.Fatalf("approved rollback: %q %v", st, r)
		}
	})
	t.Run("a value older than the newest deployed cannot come back unasked", func(t *testing.T) {
		l := deployed(t, minted("allowed", hA, tA))
		judge(t, l, minted("allowed", hB, tB))
		judge(t, l, minted("allowed", hC, tC)) // newest at tC
		if st, r := judge(t, l, approve(minted("allowed", hA, tA), hC)); r != nil || st != ReportApproved {
			t.Fatalf("approved rollback to A: %q %v", st, r)
		}
		if e := l.Minted("MYAPP_DATA_KEY"); !e.NewestSignedAt.Equal(tC) || !e.SignedAt.Equal(tA) {
			t.Fatalf("high-water %v signed %v", e.NewestSignedAt, e.SignedAt)
		}
		// B is newer than the current A but older than C, the newest ever deployed: refused.
		_, r := judge(t, l, minted("allowed", hB, tB))
		wantRefused(t, r, "rollback")
		if st, r := judge(t, l, minted("allowed", hC, tC)); r != nil || st != ReportRotated { // the newest itself
			t.Fatalf("back to the newest: %q %v", st, r)
		}
	})
	t.Run("AC5 an approval passes once, not a later change", func(t *testing.T) {
		l := deployed(t, minted("forbidden", hA, tA))
		judge(t, l, approve(minted("forbidden", hB, tB), hA))
		_, r := judge(t, l, approve(minted("forbidden", hC, tC), hA)) // the same approval file left beside C
		wantRefused(t, r, "forbidden")
		if !strings.Contains(r.Detail, "is for another change") {
			t.Errorf("detail %q", r.Detail)
		}
	})
	t.Run("approvals that do not match", func(t *testing.T) {
		l := deployed(t, minted("forbidden", hA, tA))
		s := minted("forbidden", hB, tB)
		for name, mut := range map[string]func(*Approval){
			"name":      func(a *Approval) { a.Name = "OTHER_KEY" },
			"from":      func(a *Approval) { a.FromSHA256 = hC },
			"to":        func(a *Approval) { a.ToSHA256 = hC },
			"path form": func(a *Approval) { a.Path = s.Path },
		} {
			a := approve(s, hA)
			mut(a.Approval)
			if _, r := judge(t, l, a); r == nil {
				t.Errorf("%s: passed", name)
			}
		}
	})
	t.Run("sealed rollback", func(t *testing.T) {
		l := deployed(t, sealedFile(hB, tB, "SMTP_PASSWORD"))
		if st, r := judge(t, l, sealedFile(hC, tC, "SMTP_PASSWORD")); r != nil || st != ReportRotated {
			t.Fatalf("sealed change: %q %v", st, r)
		}
		_, r := judge(t, l, sealedFile(hA, tA, "SMTP_PASSWORD"))
		wantRefused(t, r, "rollback")
		if st, r := judge(t, l, approve(sealedFile(hA, tA, "SMTP_PASSWORD"), hC)); r != nil || st != ReportApproved {
			t.Fatalf("approved sealed rollback: %q %v", st, r)
		}
	})
	t.Run("absent returns", func(t *testing.T) {
		l := deployed(t, minted("forbidden", hA, tA))
		l.Minted("MYAPP_DATA_KEY").Status = StatusAbsent
		if st, r := judge(t, l, minted("forbidden", hA, tA)); r != nil || st != ReportUnchanged || l.Minted("MYAPP_DATA_KEY").Status != StatusPresent {
			t.Fatalf("same content back: %q %v", st, r)
		}
		l.Minted("MYAPP_DATA_KEY").Status = StatusAbsent
		_, r := judge(t, l, minted("forbidden", hB, tB)) // deleted, then re-minted
		wantRefused(t, r, "forbidden")
	})
	t.Run("retired name is free", func(t *testing.T) {
		l := deployed(t, minted("forbidden", hA, tA))
		l.Minted("MYAPP_DATA_KEY").Status = StatusRetired
		if st, r := judge(t, l, minted("forbidden", hB, tA)); r != nil || st != ReportNew {
			t.Fatalf("new secret after retirement: %q %v", st, r)
		}
	})
	t.Run("by hand passes once", func(t *testing.T) {
		l := deployed(t, minted("forbidden", hA, tA))
		l.AcceptedByHand = append(l.AcceptedByHand, Pending{Identity: "MYAPP_DATA_KEY", FromSHA256: hA, ToSHA256: hC, AcceptedAt: now})
		_, r := judge(t, l, minted("forbidden", hB, tB)) // other content than accepted
		wantRefused(t, r, "forbidden")
		l.AcceptedByHand = append(l.AcceptedByHand, Pending{Identity: "MYAPP_DATA_KEY", FromSHA256: hC, ToSHA256: hB, AcceptedAt: now})
		_, r = judge(t, l, minted("forbidden", hB, tB)) // accepted from another value than the ledger holds
		wantRefused(t, r, "forbidden")
		l.AcceptedByHand = append(l.AcceptedByHand, Pending{Identity: "MYAPP_DATA_KEY", FromSHA256: hA, ToSHA256: hB, AcceptedAt: now})
		if st, r := judge(t, l, minted("forbidden", hB, tB)); r != nil || st != ReportByHand || l.Minted("MYAPP_DATA_KEY").How != HowByHand {
			t.Fatalf("by hand: %q %v", st, r)
		}
		if len(l.AcceptedByHand) != 0 {
			t.Fatalf("pending left after the content changed: %+v", l.AcceptedByHand)
		}
	})
	t.Run("review M1: an unused acceptance cannot pass a later rollback", func(t *testing.T) {
		// Deploy X; accept Y by hand; Y arrives with an approval instead; Z is approved; Y comes back
		// with no approval: a rollback, refused.
		l := deployed(t, minted("forbidden", hA, tA))
		l.AcceptedByHand = append(l.AcceptedByHand, Pending{Identity: "MYAPP_DATA_KEY", FromSHA256: hA, ToSHA256: hB, AcceptedAt: now})
		if st, r := judge(t, l, approve(minted("forbidden", hB, tB), hA)); r != nil || st != ReportApproved {
			t.Fatalf("Y approved: %q %v", st, r)
		}
		if len(l.AcceptedByHand) != 0 {
			t.Fatalf("the acceptance outlived the change it was for: %+v", l.AcceptedByHand)
		}
		if st, r := judge(t, l, approve(minted("forbidden", hC, tC), hB)); r != nil || st != ReportApproved {
			t.Fatalf("Z approved: %q %v", st, r)
		}
		_, r := judge(t, l, minted("forbidden", hB, tB))
		wantRefused(t, r, "rollback")
	})
	t.Run("a hand-written file takes a forbidden name", func(t *testing.T) {
		l := deployed(t, minted("forbidden", hA, tA))
		_, r := judge(t, l, sealedFile(hB, tB, "MYAPP_DATA_KEY"))
		wantRefused(t, r, "forbidden-name")
		if st, r := l.Judge(sealedFile(hB, tB, "MYAPP_DATA_KEY"), now, func(k, id string) bool { return k == KindMinted }); r != nil || st != ReportNew {
			t.Fatalf("with the minted secret still deployed: %q %v", st, r)
		}
	})
	t.Run("same content, other details", func(t *testing.T) {
		l := deployed(t, minted("allowed", hA, tA))
		s := minted("forbidden", hA, tB)
		if st, r := judge(t, l, s); r != nil || st != ReportResigned || l.Minted("MYAPP_DATA_KEY").Rotation != "forbidden" {
			t.Fatalf("allowed to forbidden, same content: %q %v", st, r)
		}
		s.Path = "hosts/app-host-01/elsewhere/MYAPP_DATA_KEY.env.sops"
		if st, r := judge(t, l, s); r != nil || st != ReportMoved {
			t.Fatalf("moved: %q %v", st, r)
		}
		if st, r := judge(t, l, s); r != nil || st != ReportUnchanged {
			t.Fatalf("again: %q %v", st, r)
		}
	})
}

// TestHint_FR015_Quoted: the commands a refusal suggests can be pasted whatever the file is called.
func TestHint_FR015_Quoted(t *testing.T) {
	r := &Refusal{Identity: "hosts/a/mail v2(x).env.sops", Path: "hosts/a/mail v2(x).env.sops", Approvable: true, ByHand: true}
	for _, want := range []string{"mintmark accept 'hosts/a/mail v2(x).env.sops',", "mintmark ledger accept --dir hosts/a 'hosts/a/mail v2(x).env.sops',"} {
		if h := r.Hint("--dir hosts/a "); !strings.Contains(h, want) {
			t.Errorf("lacks %q:\n%s", want, h)
		}
	}
	r = &Refusal{Identity: "MYAPP_DATA_KEY", Path: "hosts/a/.env.sops", Approvable: true, ByHand: true}
	if h := r.Hint(""); strings.Contains(h, "accept '") {
		t.Errorf("a plain path is quoted:\n%s", h)
	}
}
