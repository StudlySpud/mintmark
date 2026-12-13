package verify

import (
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// User Story 4: a re-key and a move are recognised, not mistaken for tampering. Every re-key
// here is done by the pinned sops (testkit.Rekey) and every move by git mv, as an operator would.

// newRecipient returns a fresh post-quantum recipient.
func newRecipient(t testing.TB) string {
	t.Helper()
	_, r := testkit.NewAgeKey(t, true)
	return r
}

// rekeyBase commits the minted files under the current .sops.yaml, then, as the operator's own
// change merged alone, a .sops.yaml giving host 1 the recipients rcpts; and starts the change
// branch, where the files still have the old recipients.
func (f *fixture) rekeyBase(rcpts []string) {
	f.t.Helper()
	f.r.Commit("minted")
	f.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: rcpts})
	f.r.Commit("operator: new recipients for app-host-01")
	f.r.Branch("change")
}

func TestVerify_US4_1_F67_RekeyKeepsTheReceipt_N12(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	before := testkit.ContentHash(f.r.ReadFile(p))
	receipt := string(f.r.ReadFile(p + ".mint"))

	// The operator adds a recipient and re-keys with the pinned sops.
	f.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: append(f.rcpts, newRecipient(t))})
	testkit.Rekey(t, f.r, p, f.ageKey)

	if after := testkit.ContentHash(f.r.ReadFile(p)); after != before {
		t.Fatalf("sops updatekeys changed the content hash: %s, was %s", after, before)
	}
	if string(f.r.ReadFile(p+".mint")) != receipt {
		t.Fatal("the receipt changed")
	}
	expectOK(t, f.verify(), 1)
}

func TestVerify_US4_2_F67_RekeyWithBase(t *testing.T) {
	for name, rcpts := range map[string]func(f *fixture) []string{
		"recipient added":   func(f *fixture) []string { return append(append([]string{}, f.rcpts...), newRecipient(f.t)) },
		"recipient removed": func(f *fixture) []string { return f.rcpts[:1] },
		"recipient swapped": func(f *fixture) []string { return []string{f.rcpts[0], newRecipient(f.t)} },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
			f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
			f.rekeyBase(rcpts(f))
			testkit.Rekey(t, f.r, p, f.ageKey)
			testkit.Rekey(t, f.r, host1+"MYAPP_JWT_SECRET.env.sops", f.ageKey)

			res := f.verify("--base", "main")
			expectOKBase(t, res)
			expectSummary(t, res.Stdout,
				"changes since main (C):",
				"  re-keyed | app-host-01 | MYAPP_DB_KEY",
				"  re-keyed | app-host-01 | MYAPP_JWT_SECRET",
			)
		})
	}
	t.Run("not yet re-keyed", func(t *testing.T) {
		// The base's .sops.yaml has the new recipients, the file still the old ones.
		f := newFixture(t)
		p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
		f.rekeyBase(append(append([]string{}, f.rcpts...), newRecipient(t)))
		expectFail(t, f.verify("--base", "main"), CheckRecipients, p, "missing: ")
	})
}

func TestVerify_US4_3_F67_RecipientLinesRewritten(t *testing.T) {
	// The same check as US2's F67 test, reached after a real re-key: a re-key followed by
	// rewriting the lines back for the same set is still refused against a base that has them.
	f := newFixture(t)
	p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	f.rekeyBase(append(append([]string{}, f.rcpts...), newRecipient(t)))
	testkit.Rekey(t, f.r, p, f.ageKey)
	f.r.Commit("re-keyed")
	f.r.Branch("change2")
	f.edit(p, func(s string) string {
		a, b := "sops_age__list_0__map_enc", "sops_age__list_1__map_enc"
		ra, rb := "sops_age__list_0__map_recipient", "sops_age__list_1__map_recipient"
		va, vb, wa, wb := valueOf(s, a), valueOf(s, b), valueOf(s, ra), valueOf(s, rb)
		s = replaceLine(replaceLine(s, a+"=", a+"="+vb), b+"=", b+"="+va)
		return replaceLine(replaceLine(s, ra+"=", ra+"="+wb), rb+"=", rb+"="+wa)
	})
	expectFail(t, f.verify("--base", "change"), CheckRotation, p, "recipient", "F67")
}

func TestVerify_US4_4_F69_MoveToAnotherHost(t *testing.T) {
	f := newFixture(t)
	f.withHost2()
	p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.commitBase()

	// The operator moves the file and its receipt unchanged, then re-keys it for the new host.
	q := host2 + "MYAPP_DB_KEY.env.sops"
	f.r.Mv(p, q)
	f.r.Mv(p+".mint", q+".mint")
	testkit.Rekey(t, f.r, q, f.ageKey)

	res := f.verify("--base", "main")
	expectOKBase(t, res)
	// A move that is also a re-key is reported once, as moved, and names the host it was minted for.
	expectSummary(t, res.Stdout,
		"changes since main (C):",
		"  moved | app-host-01 | MYAPP_DB_KEY | "+q+", moved from "+p+"; minted for app-host-01",
	)

	// Rotation protection follows the secret to its new path.
	f.r.Commit("moved")
	f.r.Branch("change2")
	f.mintAt(q, "MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	expectFail(t, f.verify("--base", "change"), CheckRotation, q, "MYAPP_DB_KEY for app-host-01 is rotation: forbidden")
}

func TestVerify_US4_5_F69_CopyWithoutRekeyFails(t *testing.T) {
	t.Run("copy", func(t *testing.T) {
		f := newFixture(t)
		f.withHost2()
		p := f.mint("MYAPP_DB_KEY", testkit.Fields{})
		q := host2 + "MYAPP_DB_KEY.env.sops"
		f.r.WriteFile(q, f.r.ReadFile(p))
		f.r.WriteFile(q+".mint", f.r.ReadFile(p+".mint"))
		expectFail(t, f.verify(), CheckRecipients, q, "missing: ", "extra: ")
	})
	t.Run("move without re-key", func(t *testing.T) {
		f := newFixture(t)
		f.withHost2()
		p := f.mint("MYAPP_DB_KEY", testkit.Fields{})
		f.commitBase()
		q := host2 + "MYAPP_DB_KEY.env.sops"
		f.r.Mv(p, q)
		f.r.Mv(p+".mint", q+".mint")
		res := f.verify("--base", "main")
		expectFail(t, res, CheckRecipients, q)
		if strings.Contains(string(res.Stdout), "hint:") {
			t.Errorf("a moved file is not new: no F82 hint expected\n%s", res.Stdout)
		}
	})
}

func TestVerify_US4_6_F82_MinterHasOldSopsYAML(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.rekeyBase(append(append([]string{}, f.rcpts...), newRecipient(t)))
	testkit.Rekey(t, f.r, host1+"MYAPP_JWT_SECRET.env.sops", f.ageKey)
	f.r.Commit("re-keyed")
	f.r.Branch("change2")

	// The minter still has the old .sops.yaml: it encrypts a new secret to the old recipients.
	old := f.r.ReadFile(".sops.yaml")
	f.r.Git("checkout", "HEAD~2", "--", ".sops.yaml")
	p := f.mint("MYAPP_NEW", testkit.Fields{})
	f.r.WriteFile(".sops.yaml", old)
	f.r.Git("add", ".sops.yaml")

	res := f.verify("--base", "change")
	expectFail(t, res, CheckRecipients, p, "missing: ", "hint: these are the recipients the previous .sops.yaml", "F82")

	t.Run("no hint for other causes", func(t *testing.T) {
		g := newFixture(t)
		g.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		g.rekeyBase(append(append([]string{}, g.rcpts...), newRecipient(t)))
		// Encrypted to recipients that neither the old nor the new .sops.yaml assigns.
		saved := g.r.ReadFile(".sops.yaml")
		g.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{newRecipient(t)}})
		q := g.mint("MYAPP_NEW", testkit.Fields{})
		g.r.WriteFile(".sops.yaml", saved)
		res := g.verify("--base", "main", host1+"MYAPP_NEW.env.sops")
		expectFail(t, res, CheckRecipients, q)
		if strings.Contains(string(res.Stdout), "hint:") {
			t.Errorf("unexpected hint:\n%s", res.Stdout)
		}
	})
}
