package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/ledger"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

func (e *renderHost) ledgerCmd(t *testing.T, args ...string) testkit.Result {
	t.Helper()
	full := append([]string{"ledger"}, args...)
	if len(args) > 0 && args[0] == "accept" {
		full = append([]string{"ledger", "accept", "--dir", renderDir, "--allowed-signers", e.h.AllowedSigners,
			"--operator-signers", e.h.OperatorSigners, "--ledger", e.h.Ledger}, args[1:]...)
	}
	return testkit.RunEnv(t, e.r.Dir, []string{"SOPS_AGE_KEY_FILE=" + e.h.AgeKeyFile}, full...)
}

func (e *renderHost) entry(t *testing.T, name string) ledger.Entry {
	t.Helper()
	l, err := ledger.Load(e.h.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	en := l.Minted(name)
	if en == nil {
		t.Fatalf("no ledger entry for %s", name)
	}
	return *en
}

// TestLedger_US3_AC6_ByHand: a forbidden secret re-minted is refused; ledger accept refuses
// without --yes and no terminal, changes nothing on --dry-run, records the exact content with
// --yes; the next render passes it as accepted by hand and uses the acceptance up; ledger show
// prints it; accepting again finds nothing to accept.
func TestLedger_US3_AC6_ByHand(t *testing.T) {
	const name = "MYAPP_DATA_KEY"
	e := newRenderHost(t)
	p := e.mint(t, "myapp", name, "forbidden")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
	}
	before := e.entry(t, name)
	if res := e.ledgerCmd(t, "accept", "--yes", name); res.Code != 1 || !strings.Contains(string(res.Stderr), "nothing to accept") {
		t.Errorf("nothing refused: exit %d\n%s", res.Code, res.Stderr)
	}

	e.mint(t, "myapp", name, "forbidden")
	to := testkit.ContentHash(e.r.ReadFile(p))
	res := e.render(t)
	out := string(res.Stderr)
	if res.Code != 1 || !strings.Contains(out, "rotation: forbidden") || !strings.Contains(out, "mintmark ledger accept --dir "+renderDir+" "+name) ||
		!strings.Contains(out, "mintmark accept "+p) || !strings.Contains(out, before.ContentSHA256) || !strings.Contains(out, to) {
		t.Fatalf("re-minted forbidden: exit %d\n%s", res.Code, res.Stderr)
	}

	if res := e.ledgerCmd(t, "accept", name); res.Code != 2 {
		t.Errorf("no terminal, no --yes: exit %d\n%s", res.Code, res.Stderr)
	}
	if res := e.ledgerCmd(t, "accept", "--dry-run", name); res.Code != 0 || !strings.Contains(string(res.Stdout), to) {
		t.Errorf("dry run: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	if l, _ := ledger.Load(e.h.Ledger); len(l.AcceptedByHand) != 0 {
		t.Fatal("dry run recorded an acceptance")
	}
	if res := e.ledgerCmd(t, "accept", "--yes", name); res.Code != 0 {
		t.Fatalf("accept: exit %d\n%s", res.Code, res.Stderr)
	}
	show := e.ledgerCmd(t, "show", "--ledger", e.h.Ledger)
	if show.Code != 0 || !strings.Contains(string(show.Stdout), "pending: "+name+" accepted by hand") {
		t.Errorf("show: exit %d\n%s", show.Code, show.Stdout)
	}
	var j map[string]any
	if js := e.ledgerCmd(t, "show", "--json", "--ledger", e.h.Ledger); js.Code != 0 || json.Unmarshal(js.Stdout, &j) != nil {
		t.Errorf("show --json: exit %d\n%s", js.Code, js.Stdout)
	}

	res = e.render(t)
	if res.Code != 0 || !strings.Contains(string(res.Stdout), "accepted by hand") {
		t.Fatalf("render after accept: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	if en := e.entry(t, name); en.How != ledger.HowByHand || en.ContentSHA256 != to {
		t.Errorf("entry %+v", en)
	}
	if l, _ := ledger.Load(e.h.Ledger); len(l.AcceptedByHand) != 0 {
		t.Error("the acceptance was not used up")
	}
	// Used once: another new value is refused again.
	e.mint(t, "myapp", name, "forbidden")
	if res := e.render(t); res.Code != 1 {
		t.Errorf("a later change: exit %d", res.Code)
	}
}

// TestLedger_US3_Approved: a signed approval beside the file for exactly this change passes it as
// "rotated (approved)"; an approval signed by a key not pinned on the host fails verify.
func TestLedger_US3_Approved(t *testing.T) {
	const name = "MYAPP_DATA_KEY"
	e := newRenderHost(t)
	p := e.mint(t, "myapp", name, "forbidden")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
	}
	from := e.entry(t, name).ContentSHA256
	e.mint(t, "myapp", name, "forbidden")
	to := testkit.ContentHash(e.r.ReadFile(p))
	f := testkit.ApprovalFields{MintedFor: "app-host-01", Name: name, FromSHA256: from, ToSHA256: to}

	stranger := testkit.NewOperatorKey(t)
	testkit.Approve(t, e.r, p, stranger.Signer(), f)
	if res := e.render(t); res.Code != 1 {
		t.Errorf("approval by an unpinned key: exit %d\n%s", res.Code, res.Stderr)
	}
	testkit.Approve(t, e.r, p, e.op.Signer(), f)
	res := e.render(t)
	if res.Code != 0 || !strings.Contains(string(res.Stdout), "rotated (approved)") {
		t.Fatalf("approved: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	if en := e.entry(t, name); en.How != ledger.HowApproval || en.ContentSHA256 != to {
		t.Errorf("entry %+v", en)
	}
}

// TestLedger_US3_AC4_Rollback: an allowed secret's earlier file and receipt restored from history
// is refused as a rollback; ledger accept by hand then render passes it (quickstart part 4.2).
func TestLedger_US3_AC4_Rollback(t *testing.T) {
	const name = "MYAPP_JWT_SECRET"
	e := newRenderHost(t)
	p := e.mint(t, "myapp", name, "allowed")
	oldFile, oldReceipt := e.r.ReadFile(p), e.r.ReadFile(p+".mint")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
	}
	e.mint(t, "myapp", name, "allowed")
	if res := e.render(t); res.Code != 0 || !strings.Contains(string(res.Stdout), "rotated") {
		t.Fatalf("allowed rotation: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	e.r.WriteFile(p, oldFile)
	e.r.WriteFile(p+".mint", oldReceipt)
	res := e.render(t)
	if res.Code != 1 || !strings.Contains(string(res.Stderr), "rollback") {
		t.Fatalf("rollback: exit %d\n%s", res.Code, res.Stderr)
	}
	if res := e.ledgerCmd(t, "accept", "--yes", name); res.Code != 0 {
		t.Fatalf("accept: exit %d\n%s", res.Code, res.Stderr)
	}
	if res := e.render(t); res.Code != 0 || !strings.Contains(string(res.Stdout), "accepted by hand") {
		t.Fatalf("after accept: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
}

// TestLedger_Review6_L1_Scope: a render scoped with --service and --include refused as
// forbidden-name can be accepted by hand with the same scope.
func TestLedger_Review6_L1_Scope(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "alpha", "ALPHA_KEY", "forbidden")
	e.mint(t, "beta", "BETA_KEY", "allowed")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
	}
	// Another recipient set for the hand-written file, so verify's own duplicate check (same
	// recipients) does not apply and the minted file stays: only the scope hides it.
	_, other := testkit.NewAgeKey(t, true)
	e.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/extra/`, Age: []string{e.h.Recipient, other}},
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{e.h.Recipient}})
	testkit.SignFile(t, e.r, ".sops.yaml", e.op.Signer(), testkit.NSSops)
	inc := renderDir + "/extra/mail.env.sops"
	e.sealed(t, inc, "ALPHA_KEY")
	scoped := []string{"--service", "beta", "--include", e.r.Path(inc)}
	res := e.render(t, scoped...)
	if res.Code != 1 || !strings.Contains(string(res.Stderr), "cannot take over a forbidden secret's name") {
		t.Fatalf("scoped render: exit %d\n%s", res.Code, res.Stderr)
	}
	if res := e.ledgerCmd(t, "accept", "--yes", "ALPHA_KEY"); res.Code != 1 {
		t.Errorf("unscoped accept (the minted file in scope: nothing refused): exit %d\n%s", res.Code, res.Stderr)
	}
	if res := e.ledgerCmd(t, append(append([]string{"accept", "--yes"}, scoped...), "ALPHA_KEY")...); res.Code != 0 {
		t.Fatalf("scoped accept: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	if res := e.render(t, scoped...); res.Code != 0 || !strings.Contains(string(res.Stdout), "accepted by hand") {
		t.Fatalf("after accept: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
}

// deleteMinted removes a minted file and its receipt, returning the file's content hash.
func (e *renderHost) deleteMinted(t *testing.T, p string) string {
	t.Helper()
	h := testkit.ContentHash(e.r.ReadFile(p))
	for _, f := range []string{p, p + ".mint"} {
		if err := os.Remove(e.r.Path(f)); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// TestRender_US6_Retire: a deployed deletion approval retires the ledger entry and a new value of
// the name then passes (AC4); pruning the approval afterwards changes nothing (AC6); a deletion
// without an approval never frees the name (AC5); a host that never deployed the deletion
// refuses the reuse, naming the approval and the way out; a --service run leaves other services'
// entries alone.
func TestRender_US6_Retire(t *testing.T) {
	const name = "MYAPP_DATA_KEY"
	t.Run("AC4 AC6 retired, reused, pruned", func(t *testing.T) {
		e := newRenderHost(t)
		p := e.mint(t, "myapp", name, "forbidden")
		e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
		if res := e.render(t, "--init-ledger"); res.Code != 0 {
			t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
		}
		hash := e.deleteMinted(t, p)
		d := testkit.ApproveDeletion(t, e.r, e.op.Signer(), testkit.DeletionFields{MintedFor: "app-host-01", Name: name, DeletedSHA256: hash})
		res := e.render(t)
		if res.Code != 0 || !strings.Contains(string(res.Stdout), name+"  retired by its deletion approval") {
			t.Fatalf("deletion render: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
		if en := e.entry(t, name); en.Status != ledger.StatusRetired {
			t.Fatalf("entry %+v", en)
		}
		os.Remove(e.r.Path(d)) // pruned
		e.mint(t, "myapp", name, "forbidden")
		if res := e.render(t); res.Code != 0 || !strings.Contains(string(res.Stdout), name+"  new") {
			t.Fatalf("reuse after retirement: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
	})
	t.Run("AC5 deleted without an approval", func(t *testing.T) {
		e := newRenderHost(t)
		p := e.mint(t, "myapp", name, "forbidden")
		if res := e.render(t, "--init-ledger"); res.Code != 0 {
			t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
		}
		e.deleteMinted(t, p)
		if res := e.render(t); res.Code != 0 {
			t.Fatalf("deletion render: exit %d\n%s", res.Code, res.Stderr)
		}
		if en := e.entry(t, name); en.Status != ledger.StatusAbsent {
			t.Fatalf("entry %+v", en)
		}
		e.mint(t, "myapp", name, "forbidden")
		if res := e.render(t); res.Code != 1 || !strings.Contains(string(res.Stderr), "rotation: forbidden") {
			t.Fatalf("reuse without retirement: exit %d\n%s", res.Code, res.Stderr)
		}
	})
	t.Run("a host that missed the deletion", func(t *testing.T) {
		e := newRenderHost(t)
		p := e.mint(t, "myapp", name, "forbidden")
		if res := e.render(t, "--init-ledger"); res.Code != 0 {
			t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
		}
		hash := e.deleteMinted(t, p)
		d := testkit.ApproveDeletion(t, e.r, e.op.Signer(), testkit.DeletionFields{MintedFor: "app-host-01", Name: name, DeletedSHA256: hash})
		e.mint(t, "myapp", name, "forbidden") // the next deploy it sees already has the new secret
		res := e.render(t)
		if out := string(res.Stderr); res.Code != 1 || !strings.Contains(out, d) || !strings.Contains(out, "mintmark ledger accept --dir "+renderDir+" "+name) {
			t.Fatalf("missed deletion: exit %d\n%s", res.Code, res.Stderr)
		}
		if res := e.ledgerCmd(t, "accept", "--yes", name); res.Code != 0 {
			t.Fatalf("accept: exit %d\n%s", res.Code, res.Stderr)
		}
		if res := e.render(t); res.Code != 0 {
			t.Fatalf("after accept: exit %d\n%s", res.Code, res.Stderr)
		}
	})
	t.Run("--service touches only its scope", func(t *testing.T) {
		e := newRenderHost(t)
		p := e.mint(t, "alpha", "ALPHA_KEY", "forbidden")
		e.mint(t, "beta", "BETA_KEY", "allowed")
		if res := e.render(t, "--init-ledger"); res.Code != 0 {
			t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
		}
		hash := e.deleteMinted(t, p)
		testkit.ApproveDeletion(t, e.r, e.op.Signer(), testkit.DeletionFields{MintedFor: "app-host-01", Name: "ALPHA_KEY", Service: "alpha", DeletedSHA256: hash})
		if res := e.render(t, "--service", "beta"); res.Code != 0 {
			t.Fatalf("beta render: exit %d\n%s", res.Code, res.Stderr)
		}
		if en := e.entry(t, "ALPHA_KEY"); en.Status != ledger.StatusPresent {
			t.Fatalf("a beta render changed alpha's entry: %+v", en)
		}
		if res := e.render(t, "--service", "alpha"); res.Code != 0 {
			t.Fatalf("alpha render: exit %d\n%s", res.Code, res.Stderr)
		}
		if en := e.entry(t, "ALPHA_KEY"); en.Status != ledger.StatusRetired {
			t.Fatalf("alpha render: %+v", en)
		}
	})
	t.Run("--service does not retire an absent entry of another service", func(t *testing.T) {
		e := newRenderHost(t)
		p := e.mint(t, "alpha", "ALPHA_KEY", "forbidden")
		e.mint(t, "beta", "BETA_KEY", "allowed")
		if res := e.render(t, "--init-ledger"); res.Code != 0 {
			t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
		}
		hash := e.deleteMinted(t, p)
		if res := e.render(t); res.Code != 0 { // marks ALPHA_KEY absent
			t.Fatalf("deletion render: exit %d\n%s", res.Code, res.Stderr)
		}
		testkit.ApproveDeletion(t, e.r, e.op.Signer(), testkit.DeletionFields{MintedFor: "app-host-01", Name: "ALPHA_KEY", Service: "alpha", DeletedSHA256: hash})
		if res := e.render(t, "--service", "beta"); res.Code != 0 || strings.Contains(string(res.Stdout), "retired") {
			t.Fatalf("beta render: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
		if en := e.entry(t, "ALPHA_KEY"); en.Status != ledger.StatusAbsent {
			t.Fatalf("a beta render retired alpha's entry: %+v", en)
		}
	})
	t.Run("an approval for another host retires nothing", func(t *testing.T) {
		e := newRenderHost(t)
		p := e.mint(t, "myapp", name, "forbidden")
		if res := e.render(t, "--init-ledger"); res.Code != 0 {
			t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
		}
		hash := e.deleteMinted(t, p)
		testkit.ApproveDeletion(t, e.r, e.op.Signer(), testkit.DeletionFields{MintedFor: "app-host-02", Name: name, DeletedSHA256: hash})
		if res := e.render(t); res.Code != 0 || strings.Contains(string(res.Stdout), "retired") {
			t.Fatalf("deletion render: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
		if en := e.entry(t, name); en.Status != ledger.StatusAbsent {
			t.Fatalf("entry %+v", en)
		}
	})
	t.Run("an approval for other content retires nothing", func(t *testing.T) {
		e := newRenderHost(t)
		p := e.mint(t, "myapp", name, "forbidden")
		if res := e.render(t, "--init-ledger"); res.Code != 0 {
			t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
		}
		e.deleteMinted(t, p)
		testkit.ApproveDeletion(t, e.r, e.op.Signer(), testkit.DeletionFields{MintedFor: "app-host-01", Name: name,
			DeletedSHA256: strings.Repeat("0", 64)})
		if res := e.render(t); res.Code != 0 || strings.Contains(string(res.Stdout), "retired") {
			t.Fatalf("deletion render: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
		if en := e.entry(t, name); en.Status != ledger.StatusAbsent {
			t.Fatalf("entry %+v", en)
		}
	})
}

// TestLedger_FinalReview_L1_HintRunsAsGiven: the refusal's break-glass hint carries the refused
// render's own --dir and --service, and that exact command, run from the same folder, accepts it.
func TestLedger_FinalReview_L1_HintRunsAsGiven(t *testing.T) {
	const name = "MYAPP_DATA_KEY"
	e := newRenderHost(t)
	e.mint(t, "myapp", name, "forbidden")
	app := e.r.Path(renderDir + "/myapp")
	if err := os.MkdirAll(app, 0o755); err != nil {
		t.Fatal(err)
	}
	rend := func() testkit.Result {
		return e.h.Render(t, app, "--dir", "..", "--service", "myapp", "--out", e.out, "--init-ledger")
	}
	if res := rend(); res.Code != 0 {
		t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
	}
	e.mint(t, "myapp", name, "forbidden")
	res := rend()
	want := "mintmark ledger accept --dir .. --service myapp " + name
	if res.Code != 1 || !strings.Contains(string(res.Stderr), want) {
		t.Fatalf("refused render: exit %d, want 1 and %q\n%s", res.Code, want, res.Stderr)
	}
	acc := testkit.RunEnv(t, app, []string{"SOPS_AGE_KEY_FILE=" + e.h.AgeKeyFile}, "ledger", "accept", "--allowed-signers",
		e.h.AllowedSigners, "--operator-signers", e.h.OperatorSigners, "--ledger", e.h.Ledger, "--yes",
		"--dir", "..", "--service", "myapp", name)
	if acc.Code != 0 {
		t.Fatalf("the hinted command: exit %d\n%s%s", acc.Code, acc.Stdout, acc.Stderr)
	}
	if res := rend(); res.Code != 0 {
		t.Errorf("render after the acceptance: exit %d\n%s", res.Code, res.Stderr)
	}
}

// TestRender_Issue40_UnusedHandAcceptanceDropped: an acceptance by hand that the next render
// covering its secret does not use, because the repository holds other content or no such
// secret, is dropped and said so; one outside the render's scope is kept; one that is used is
// not reported as dropped (FR-028, contract ledger-and-mint.md).
func TestRender_Issue40_UnusedHandAcceptanceDropped(t *testing.T) {
	// refusedThenAccepted renders A as forbidden, re-mints it, sees the refusal and accepts the new
	// content by hand, then puts the deployed content back: the acceptance is now unused.
	refusedThenAccepted := func(t *testing.T, e *renderHost, name string, scope ...string) string {
		t.Helper()
		p := e.mint(t, "alpha", name, "forbidden")
		if res := e.render(t, append([]string{"--init-ledger"}, scope...)...); res.Code != 0 {
			t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
		}
		file, rec := e.r.ReadFile(p), e.r.ReadFile(p+".mint")
		e.mint(t, "alpha", name, "forbidden")
		if res := e.render(t, scope...); res.Code != 1 {
			t.Fatalf("re-minted forbidden: exit %d\n%s", res.Code, res.Stderr)
		}
		if res := e.ledgerCmd(t, append(append([]string{"accept", "--yes"}, scope...), name)...); res.Code != 0 {
			t.Fatalf("accept: exit %d\n%s", res.Code, res.Stderr)
		}
		e.r.WriteFile(p, file)
		e.r.WriteFile(p+".mint", rec)
		return p
	}
	pending := func(t *testing.T, e *renderHost) int {
		t.Helper()
		l, err := ledger.Load(e.h.Ledger)
		if err != nil {
			t.Fatal(err)
		}
		return len(l.AcceptedByHand)
	}
	const name = "ALPHA_KEY"

	t.Run("other content", func(t *testing.T) {
		e := newRenderHost(t)
		refusedThenAccepted(t, e, name)
		res := e.render(t)
		if res.Code != 0 || !strings.Contains(string(res.Stdout), "dropped an unused hand acceptance for "+name+" (accepted 20") {
			t.Fatalf("render: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
		if n := pending(t, e); n != 0 {
			t.Errorf("%d acceptances left", n)
		}
		if show := e.ledgerCmd(t, "show", "--ledger", e.h.Ledger); strings.Contains(string(show.Stdout), "pending:") {
			t.Errorf("ledger show still lists it:\n%s", show.Stdout)
		}
		if res := e.render(t); strings.Contains(string(res.Stdout), "dropped") {
			t.Errorf("dropped twice:\n%s", res.Stdout)
		}
	})
	t.Run("no such secret", func(t *testing.T) {
		e := newRenderHost(t)
		p := refusedThenAccepted(t, e, name)
		e.mint(t, "beta", "BETA_KEY", "allowed") // something left to render
		for _, f := range []string{p, p + ".mint"} {
			if err := os.Remove(e.r.Path(f)); err != nil {
				t.Fatal(err)
			}
		}
		var j struct {
			Dropped []struct {
				Identity   string `json:"identity"`
				AcceptedAt string `json:"accepted_at"`
			} `json:"dropped_acceptances"`
		}
		res := e.render(t, "--json")
		if res.Code != 0 || json.Unmarshal(res.Stdout, &j) != nil || len(j.Dropped) != 1 || j.Dropped[0].Identity != name || j.Dropped[0].AcceptedAt == "" {
			t.Fatalf("render --json: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
		if n := pending(t, e); n != 0 {
			t.Errorf("%d acceptances left", n)
		}
	})
	t.Run("outside the render's scope", func(t *testing.T) {
		e := newRenderHost(t)
		e.mint(t, "beta", "BETA_KEY", "allowed")
		refusedThenAccepted(t, e, name)
		if res := e.render(t, "--service", "beta"); res.Code != 0 || strings.Contains(string(res.Stdout), "dropped") {
			t.Fatalf("render of another service: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
		if n := pending(t, e); n != 1 {
			t.Fatalf("%d acceptances, want the one kept", n)
		}
		if res := e.render(t, "--service", "alpha"); res.Code != 0 || !strings.Contains(string(res.Stdout), "dropped an unused hand acceptance for "+name) {
			t.Fatalf("render of its service: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
	})
	t.Run("not saved when the render fails", func(t *testing.T) {
		e := newRenderHost(t)
		refusedThenAccepted(t, e, name)
		// A hand-written file under another rule defining the same name fails the render at
		// its duplicate-name step, after the drop: nothing is saved, so nothing is reported.
		_, other := testkit.NewAgeKey(t, true)
		e.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/extra/`, Age: []string{e.h.Recipient, other}},
			testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{e.h.Recipient}})
		testkit.SignFile(t, e.r, ".sops.yaml", e.op.Signer(), testkit.NSSops)
		e.sealed(t, renderDir+"/extra/dup.env.sops", name)
		var j struct {
			Result  string            `json:"result"`
			Dropped []json.RawMessage `json:"dropped_acceptances"`
			Retired []string          `json:"retired"`
		}
		res := e.render(t, "--json")
		if res.Code != 1 || json.Unmarshal(res.Stdout, &j) != nil || j.Result != "refused" || j.Dropped == nil || len(j.Dropped) != 0 || j.Retired == nil {
			t.Fatalf("failed render --json: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
		if n := pending(t, e); n != 1 {
			t.Errorf("%d acceptances, want the one kept", n)
		}
	})
	t.Run("used", func(t *testing.T) {
		e := newRenderHost(t)
		e.mint(t, "alpha", name, "forbidden")
		if res := e.render(t, "--init-ledger"); res.Code != 0 {
			t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
		}
		e.mint(t, "alpha", name, "forbidden")
		if res := e.render(t); res.Code != 1 {
			t.Fatalf("re-minted: exit %d", res.Code)
		}
		if res := e.ledgerCmd(t, "accept", "--yes", name); res.Code != 0 {
			t.Fatalf("accept: exit %d\n%s", res.Code, res.Stderr)
		}
		res := e.render(t)
		if res.Code != 0 || !strings.Contains(string(res.Stdout), "accepted by hand") || strings.Contains(string(res.Stdout), "dropped") {
			t.Fatalf("render: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
	})
}

// TestLedger_FR004_AcceptFull: an acceptance that would make the ledger too large to read back is
// refused, and the ledger stays as it was.
func TestLedger_FR004_AcceptFull(t *testing.T) {
	const name = "MYAPP_DATA_KEY"
	e := newRenderHost(t)
	e.mint(t, "myapp", name, "forbidden")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	e.fillLedger(t)
	e.mint(t, "myapp", name, "forbidden")
	unchanged := e.before(t)
	res := e.ledgerCmd(t, "accept", "--yes", name)
	if res.Code != 2 || !strings.Contains(string(res.Stderr), "larger than 8 MiB") || !strings.Contains(string(res.Stderr), "nothing was changed") {
		t.Errorf("exit %d\n%s", res.Code, res.Stderr)
	}
	unchanged("full")
}

// TestLedger_FR015_HintPasted: the command a refusal suggests for a sealed file with a space in its
// name is quoted, and it works.
func TestLedger_FR015_HintPasted(t *testing.T) {
	e := newRenderHost(t)
	p := renderDir + "/mail v2.env.sops"
	seal := func(at string) {
		testkit.EncryptLines(t, e.r, p, "SMTP_PASSWORD="+testkit.Canary("smtp"))
		testkit.Seal(t, e.r, p, e.op.Signer(), testkit.SealFields{SealedAt: at})
	}
	seal("2026-12-06T09:10:11Z")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	seal("2026-12-05T09:10:11Z")
	res := e.render(t)
	if out := string(res.Stderr); res.Code != 1 || !strings.Contains(out, "mintmark accept '"+p+"'") || !strings.Contains(out, "mintmark ledger accept --dir "+renderDir+" '"+p+"'") {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	if res := e.ledgerCmd(t, "accept", "--yes", p); res.Code != 0 {
		t.Fatalf("accept: exit %d\n%s", res.Code, res.Stderr)
	}
	if res := e.render(t); res.Code != 0 {
		t.Errorf("after accept: exit %d\n%s", res.Code, res.Stderr)
	}
}

// TestLedger_Init: ledger init starts an empty ledger and its folder, mode 0700, once; the next
// render needs no --init-ledger; a ledger already there is never replaced.
func TestLedger_Init(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	dir := filepath.Join(e.h.Dir, "var", "lib", "mintmark")
	e.h.Ledger = filepath.Join(dir, "ledger.json")
	if res := e.ledgerCmd(t, "init", "--ledger", e.h.Ledger); res.Code != 0 {
		t.Fatalf("init: exit %d\n%s", res.Code, res.Stderr)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("ledger folder: %v %v", fi, err)
	}
	if fi, err := os.Stat(e.h.Ledger); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("ledger: %v %v", fi, err)
	}
	if res := e.render(t); res.Code != 0 {
		t.Fatalf("render after init: exit %d\n%s", res.Code, res.Stderr)
	}
	before, err := os.ReadFile(e.h.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	if res := e.ledgerCmd(t, "init", "--ledger", e.h.Ledger); res.Code != 1 || !strings.Contains(string(res.Stderr), "already a ledger") {
		t.Errorf("second init: exit %d\n%s", res.Code, res.Stderr)
	}
	if after, _ := os.ReadFile(e.h.Ledger); string(after) != string(before) {
		t.Error("a second init changed the ledger")
	}
}
