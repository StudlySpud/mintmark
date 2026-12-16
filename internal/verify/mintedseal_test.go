package verify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// vouch replaces p's receipt with a minted-file seal signed by alice.
func (f *sealFixture) vouch(p string, override map[string]string) {
	f.t.Helper()
	o := map[string]string{"sealed_by": "alice"}
	for k, v := range override {
		o[k] = v
	}
	testkit.SealMinted(f.t, f.r, p, f.op.Signer(), testkit.MintedSealFields{Override: o})
}

// vouchedBase commits a base with an allowed secret and a forbidden MYAPP_DATA_KEY, and returns
// the forbidden one's path.
func (f *sealFixture) vouchedBase() string {
	f.t.Helper()
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	p := f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden"})
	f.commitBase()
	return p
}

// TestVerify_US7_AC2_Vouched: a receipt replaced by the operator's minted-file seal for the same
// secret passes, reported first as vouched for by the operator, in text and JSON; without --base
// the file verifies as a minted secret.
func TestVerify_US7_AC2_Vouched(t *testing.T) {
	f := newSealFixture(t)
	p := f.vouchedBase()
	f.vouch(p, nil)
	if res := f.verify(); res.Code != 0 {
		t.Fatalf("verify: exit %d\n%s", res.Code, res.Stdout)
	}
	res := f.verify("--base", "main")
	expectOKBase(t, res)
	expectSummary(t, res.Stdout, "changes since main (C):",
		"  VOUCHED FOR BY THE OPERATOR (receipt replaced, by alice) | app-host-01 | MYAPP_DATA_KEY | "+p)
	res = f.verify("--base", "main", "--json")
	var j struct {
		Changes []struct {
			Kind     string       `json:"kind"`
			Rotation string       `json:"rotation"`
			Approval *ApprovalRef `json:"approval"`
		} `json:"changes"`
	}
	if err := json.Unmarshal(res.Stdout, &j); err != nil || len(j.Changes) != 1 || j.Changes[0].Kind != KindVouched ||
		j.Changes[0].Rotation != "forbidden" || j.Changes[0].Approval == nil || j.Changes[0].Approval.AcceptedBy != "alice" {
		t.Fatalf("json: %v\n%s", err, res.Stdout)
	}
}

// TestVerify_US7_Differs: a minted-file seal that does not stand for exactly the receipt it
// replaces fails.
func TestVerify_US7_Differs(t *testing.T) {
	for _, tc := range []struct{ key, value, want string }{
		{"rotation", "allowed", "rotation is allowed"},
		{"service", "other", "service is other"},
		{"minted_at", "2026-01-01T00:00:00Z", "minted_at is 2026-01-01T00:00:00Z"},
		{"minted_by", "mint-02", "minted_by is mint-02"},
		{"receipt_sha256", strings.Repeat("1", 64), "receipt_sha256 is"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			f := newSealFixture(t)
			p := f.vouchedBase()
			f.vouch(p, map[string]string{tc.key: tc.value})
			expectFail(t, f.verify("--base", "main"), CheckRotation, p, "does not stand for the receipt it replaces", tc.want)
		})
	}
	t.Run("name", func(t *testing.T) {
		// Another name is another secret: the forbidden one is then deleted without approval.
		f := newSealFixture(t)
		p := f.vouchedBase()
		f.vouch(p, map[string]string{"name": "MYAPP_OTHER_KEY"})
		if res := f.verify("--base", "main"); res.Code != 1 {
			t.Fatalf("exit %d\n%s", res.Code, res.Stdout)
		}
	})
	t.Run("content", func(t *testing.T) {
		f := newSealFixture(t)
		p := f.vouchedBase()
		f.vouch(p, map[string]string{"content_sha256": strings.Repeat("2", 64)})
		expectFail(t, f.verify("--base", "main"), CheckContentHash, p, "does not match its minted-file seal")
	})
}

// TestVerify_US7_Keys: a minted-file seal counts only when an operator key signed it in its own
// namespace; the minter's key cannot stand in for the operator's, nor the operator's for the
// minter's (invariant 7).
func TestVerify_US7_Keys(t *testing.T) {
	t.Run("unknown operator key", func(t *testing.T) {
		f := newSealFixture(t)
		p := f.vouchedBase()
		stranger := testkit.NewOperatorKey(t)
		testkit.SealMinted(t, f.r, p, stranger.Signer(), testkit.MintedSealFields{Override: map[string]string{"sealed_by": "alice"}})
		expectFail(t, f.verify("--base", "main"), CheckSignature, p+".seal")
	})
	t.Run("minter key", func(t *testing.T) {
		f := newSealFixture(t)
		p := f.vouchedBase()
		minter := func(t testing.TB, m []byte, ns string) []byte { return testkit.Sign(t, f.key, m, ns, "") }
		testkit.SealMinted(t, f.r, p, minter, testkit.MintedSealFields{Override: map[string]string{"sealed_by": "alice"}})
		expectFail(t, f.verify("--base", "main"), CheckSignature, p+".seal")
	})
	t.Run("hand-written seal namespace", func(t *testing.T) {
		f := newSealFixture(t)
		p := f.vouchedBase()
		testkit.SealMinted(t, f.r, p, f.op.Signer(), testkit.MintedSealFields{Override: map[string]string{"sealed_by": "alice"},
			Namespace: testkit.NSSeal})
		expectFail(t, f.verify("--base", "main"), CheckSignature, p+".seal")
	})
	t.Run("operator key for a receipt", func(t *testing.T) {
		f := newSealFixture(t)
		p := host1 + "MYAPP_DATA_KEY.env.sops"
		testkit.Encrypt(t, f.r, p, "MYAPP_DATA_KEY", testkit.Canary("x"))
		testkit.Mint(t, f.r, p, f.op.Private, testkit.Fields{})
		expectFail(t, f.verify(), CheckSignature, p+".mint")
	})
	t.Run("on a hand-written file", func(t *testing.T) {
		f := newSealFixture(t)
		p := f.vouchedBase()
		f.vouch(p, nil)
		q := host1 + "vendor.yaml"
		testkit.EncryptAs(t, f.r, q, "yaml", []byte("token: "+testkit.Canary("vendor")+"\n"))
		f.r.WriteFile(q+".seal", f.r.ReadFile(p+".seal"))
		expectFail(t, f.verify(), CheckPairing, q+".seal", "not a minted dotenv file")
	})
}

// TestVerify_US7_AC4_LaterChanges: once vouched for, the secret is judged as minted with its
// rotation: unchanged it is no change; new content is refused without an approval and passes with
// one.
func TestVerify_US7_AC4_LaterChanges(t *testing.T) {
	f := newSealFixture(t)
	p := f.vouchedBase()
	f.vouch(p, nil)
	f.r.Commit("vouched")
	f.r.Git("branch", "-f", "main")
	from := testkit.ContentHash(f.r.ReadFile(p))
	if res := f.verify("--base", "main"); res.Code != 0 || !strings.Contains(string(res.Stdout), "no changes to secret files") {
		t.Fatalf("an unchanged minted-file seal: exit %d\n%s", res.Code, res.Stdout)
	}

	f.remove(p + ".seal")
	testkit.Encrypt(t, f.r, p, "MYAPP_DATA_KEY", testkit.Canary("new"))
	f.receipt(p, testkit.Fields{Rotation: "forbidden", MintedAt: "2026-12-20T00:00:00Z"})
	expectFail(t, f.verify("--base", "main"), CheckRotation, p, "rotation: forbidden")
	f.approve(p, testkit.ApprovalFields{FromSHA256: from, ToSHA256: testkit.ContentHash(f.r.ReadFile(p)),
		Reason: "key copied, rotated deliberately"})
	expectOKBase(t, f.verify("--base", "main"))
}

// TestVerify_US7_SignedBy: --signed-by lists minted-file seals and deletion approvals the key
// signed, so retiring a key shows everything it vouched for.
func TestVerify_US7_SignedBy(t *testing.T) {
	f := newSealFixture(t)
	p := f.vouchedBase()
	f.vouch(p, nil)
	d := testkit.ApproveDeletion(t, f.r, f.op.Signer(), testkit.DeletionFields{MintedFor: "app-host-01", Name: "MYAPP_GONE_KEY",
		DeletedSHA256: strings.Repeat("3", 64), AcceptedBy: "alice"})
	res := f.verify("--signed-by", f.op.Fingerprint(t))
	out := string(res.Stdout)
	for _, want := range []string{"seal        " + p + ".seal (verifies)", "approval    " + d + " (verifies)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

// TestVerify_Review8_M1_ReplacesNoReceipt: a minted-file seal passes only in place of the
// receipt it stands for, or unchanged from the base; otherwise a value the minter never made
// would be reported as minted: a new file, new content, or a move and a vouch in one change.
func TestVerify_Review8_M1_ReplacesNoReceipt(t *testing.T) {
	const want = "replaces no receipt"
	t.Run("a new file", func(t *testing.T) {
		f := newSealFixture(t)
		f.vouchedBase()
		p := f.mint("MYAPP_NEW_KEY", testkit.Fields{})
		f.vouch(p, nil)
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, want)
	})
	t.Run("new content", func(t *testing.T) {
		f := newSealFixture(t)
		f.mint("MYAPP_DATA_KEY", testkit.Fields{})
		p := host1 + "MYAPP_JWT_SECRET.env.sops"
		testkit.Encrypt(t, f.r, p, "MYAPP_JWT_SECRET", testkit.Canary("old"))
		f.receipt(p, testkit.Fields{})
		f.vouch(p, nil)
		f.commitBase()
		f.remove(p + ".seal")
		testkit.Encrypt(t, f.r, p, "MYAPP_JWT_SECRET", testkit.Canary("new"))
		f.receipt(p, testkit.Fields{MintedAt: "2026-12-20T00:00:00Z"})
		f.vouch(p, nil)
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, want)
	})
	t.Run("moved and vouched", func(t *testing.T) {
		f := newSealFixture(t)
		p := f.vouchedBase()
		q := strings.Replace(p, "/myapp/", "/other/", 1)
		f.r.WriteFile(q, f.r.ReadFile(p))
		f.r.WriteFile(q+".mint", f.r.ReadFile(p+".mint"))
		f.remove(p)
		f.remove(p + ".mint")
		f.vouch(q, nil)
		expectFail(t, f.verify("--base", "main"), CheckRotation, q, want)
	})
	t.Run("an unchanged seal moved", func(t *testing.T) {
		f := newSealFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		p := f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden"})
		f.vouch(p, nil)
		f.commitBase()
		q := strings.Replace(p, "/myapp/", "/other/", 1)
		f.r.WriteFile(q, f.r.ReadFile(p))
		f.r.WriteFile(q+".seal", f.r.ReadFile(p+".seal"))
		f.remove(p)
		f.remove(p + ".seal")
		res := f.verify("--base", "main")
		expectOKBase(t, res)
		if !strings.Contains(string(res.Stdout), "moved") {
			t.Errorf("not reported as moved:\n%s", res.Stdout)
		}
	})
}
