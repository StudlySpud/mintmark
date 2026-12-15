package main

import (
	"encoding/json"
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
	if res.Code != 1 || !strings.Contains(out, "rotation: forbidden") || !strings.Contains(out, "mintmark ledger accept "+name) ||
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
