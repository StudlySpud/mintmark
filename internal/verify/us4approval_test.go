package verify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// forbiddenChange commits a base with a rotation: forbidden secret and starts a change that
// mints it again, so it has new content. It returns the path and both content hashes.
func (f *sealFixture) forbiddenChange() (p, from, to string) {
	f.t.Helper()
	p = f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden"})
	from = testkit.ContentHash(f.r.ReadFile(p))
	f.r.Commit("base")
	f.r.Branch("change")
	f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden", MintedAt: "2026-12-08T01:02:03Z"})
	return p, from, testkit.ContentHash(f.r.ReadFile(p))
}

// approve writes p's approval, signed by alice, for the minted identity by default.
func (f *sealFixture) approve(p string, a testkit.ApprovalFields) {
	f.t.Helper()
	if a.MintedFor == "" && a.Path == "" {
		a.MintedFor, a.Name = "app-host-01", "MYAPP_DATA_KEY"
	}
	if a.AcceptedBy == "" {
		a.AcceptedBy = "alice"
	}
	testkit.Approve(f.t, f.r, p, f.op.Signer(), a)
}

// TestVerify_US4_2_ApprovedChangePasses: scenario 2: with a matching approval the change passes,
// listed first as an approved change to a forbidden secret, with the reason; JSON carries it.
func TestVerify_US4_2_ApprovedChangePasses(t *testing.T) {
	f := newSealFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	p, from, to := f.forbiddenChange()
	f.mint("MYAPP_ZZ_NEW", testkit.Fields{})
	f.approve(p, testkit.ApprovalFields{FromSHA256: from, ToSHA256: to, Reason: "suspected leak"})
	res := f.verify("--base", "main")
	expectOKBase(t, res)
	expectSummary(t, res.Stdout,
		"changes since main (C):",
		"  ROTATED (rotation: forbidden, approved: suspected leak) | app-host-01 | MYAPP_DATA_KEY",
		"  added | app-host-01 | MYAPP_ZZ_NEW | "+host1+"MYAPP_ZZ_NEW.env.sops",
	)
	if !strings.Contains(string(res.Stdout), "1 approval") {
		t.Errorf("approval not counted:\n%s", res.Stdout)
	}

	js := f.verify("--base", "main", "--json")
	var out struct {
		Counts  map[string]int `json:"counts"`
		Changes []struct {
			Kind     string `json:"kind"`
			Sealed   bool   `json:"sealed"`
			Approval *struct {
				Reason     string `json:"reason"`
				AcceptedAt string `json:"accepted_at"`
			} `json:"approval"`
		} `json:"changes"`
	}
	if err := json.Unmarshal(js.Stdout, &out); err != nil {
		t.Fatalf("%v:\n%s", err, js.Stdout)
	}
	if out.Counts["approvals"] != 1 || len(out.Changes) != 2 || out.Changes[0].Approval == nil ||
		out.Changes[0].Approval.Reason != "suspected leak" || out.Changes[0].Approval.AcceptedAt != "2026-12-07T10:00:00Z" ||
		out.Changes[0].Sealed || out.Changes[1].Approval != nil {
		t.Errorf("JSON:\n%s", js.Stdout)
	}
}

// TestVerify_US4_3_MissingOrMismatched: scenario 3: without an approval, or with one that does
// not match exactly, the change fails; a mismatch names the field.
func TestVerify_US4_3_MissingOrMismatched(t *testing.T) {
	f := newSealFixture(t)
	p, from, to := f.forbiddenChange()
	wantFail(t, f.verify("--base", "main"), CheckRotation, p, "rotation: forbidden at main", "mintmark accept "+p,
		`Runbook: docs/operator-guide.md, "Approving a forbidden rotation".`)

	other := strings.Repeat("0", 64)
	for field, a := range map[string]testkit.ApprovalFields{
		"from_sha256": {FromSHA256: other, ToSHA256: to},
		"to_sha256":   {FromSHA256: from, ToSHA256: other},
		"minted_for":  {MintedFor: "app-host-02", Name: "MYAPP_DATA_KEY", FromSHA256: from, ToSHA256: to},
		"name":        {MintedFor: "app-host-01", Name: "MYAPP_OTHER", FromSHA256: from, ToSHA256: to},
	} {
		t.Run(field, func(t *testing.T) {
			f.approve(p, a)
			wantFail(t, f.verify("--base", "main"), CheckRotation, p, "approval", field, "does not match", "mintmark accept")
		})
	}
}

// TestVerify_US4_4_UntrustedKey: scenario 4: an approval by a key not in the base's operator
// signers, including one the change adds, fails; so does an accepted_by that is not the signing
// entry's name (F85).
func TestVerify_US4_4_UntrustedKey(t *testing.T) {
	f := newSealFixture(t)
	p, from, to := f.forbiddenChange()
	stranger := testkit.NewOperatorKey(t)
	testkit.Approve(t, f.r, p, stranger.Signer(), testkit.ApprovalFields{MintedFor: "app-host-01", Name: "MYAPP_DATA_KEY",
		FromSHA256: from, ToSHA256: to, AcceptedBy: "alice"})
	wantFail(t, f.verify("--base", "main"), CheckSignature, p+".accept", "operator")

	f.r.WriteOperatorSigners(aliceEntry(f.op.PublicKey), testkit.OperatorSigner(stranger.PublicKey))
	if res := f.verify("--base", "main"); res.Code != 1 || !strings.Contains(string(res.Stdout), "FAILED ") {
		t.Errorf("an approval by a key the change adds passed:\n%s", res.Stdout)
	}

	f.r.WriteOperatorSigners(aliceEntry(f.op.PublicKey))
	f.approve(p, testkit.ApprovalFields{FromSHA256: from, ToSHA256: to, AcceptedBy: "bob"})
	wantFail(t, f.verify("--base", "main"), CheckSignature, p+".accept", "alice", "bob")
}

// TestVerify_US4_5_StaleApproval: scenario 5: an approval merged with an earlier change lets a
// later change through nothing: its from_sha256 no longer matches.
func TestVerify_US4_5_StaleApproval(t *testing.T) {
	f := newSealFixture(t)
	p, from, to := f.forbiddenChange()
	f.approve(p, testkit.ApprovalFields{FromSHA256: from, ToSHA256: to})
	expectOKBase(t, f.verify("--base", "main"))
	f.r.Commit("approved change")
	f.r.Git("checkout", "-q", "main")
	f.r.Git("merge", "-q", "--ff-only", "change")
	f.r.Branch("again")
	f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden", MintedAt: "2026-12-09T01:02:03Z"})
	wantFail(t, f.verify("--base", "main"), CheckRotation, p, "from_sha256", "does not match")
}

// TestVerify_US4_7_InertApprovals: a sealed-file approval and an approval matching no change are
// checked for form and signature and let nothing through; an approval without its file, or
// malformed, fails.
func TestVerify_US4_7_InertApprovals(t *testing.T) {
	f := newSealFixture(t)
	sealed := hand + "mail.env.sops"
	f.handDotenv(sealed)
	f.seal(sealed, testkit.SealFields{})
	minted := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	h := strings.Repeat("a", 64)
	f.approve(sealed, testkit.ApprovalFields{Path: sealed, FromSHA256: h, ToSHA256: strings.Repeat("b", 64)})
	f.approve(minted, testkit.ApprovalFields{MintedFor: "app-host-01", Name: "MYAPP_JWT_SECRET", FromSHA256: h, ToSHA256: strings.Repeat("c", 64)})
	res := f.verify()
	wantPass(t, res)
	if !strings.Contains(string(res.Stdout), "2 approvals") {
		t.Errorf("approvals not counted:\n%s", res.Stdout)
	}

	f.approve(sealed, testkit.ApprovalFields{Path: hand + "other.env.sops", FromSHA256: h, ToSHA256: strings.Repeat("b", 64)})
	wantFail(t, f.verify(), CheckApproval, sealed+".accept", "path", sealed)
	f.approve(sealed, testkit.ApprovalFields{MintedFor: "app-host-01", Name: "SMTP_PASSWORD", FromSHA256: h, ToSHA256: strings.Repeat("b", 64)})
	wantFail(t, f.verify(), CheckApproval, sealed+".accept", "sealed", "path:")
	f.approve(sealed, testkit.ApprovalFields{Path: sealed, FromSHA256: h, ToSHA256: strings.Repeat("b", 64)})

	f.approve(minted, testkit.ApprovalFields{Path: minted, FromSHA256: h, ToSHA256: strings.Repeat("c", 64)})
	wantFail(t, f.verify(), CheckApproval, minted+".accept", "receipt", "minted_for")
	f.remove(minted + ".accept")

	f.r.WriteFile(hand+"gone.env.sops.accept", f.r.ReadFile(sealed+".accept"))
	wantFail(t, f.verify(), CheckPairing, hand+"gone.env.sops.accept", "approval", "no SOPS-encrypted file")
	f.remove(hand + "gone.env.sops.accept")

	f.r.WriteFile(sealed+".accept", []byte("mintmark-accept/v1\nbogus: 1\n"))
	wantFail(t, f.verify(), CheckApproval, sealed+".accept", "mintmark accept")
}

// TestVerify_US4_NoOperatorSigners: without operator signers no approval can be trusted.
func TestVerify_US4_NoOperatorSigners(t *testing.T) {
	f := newSealFixture(t)
	minted := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.approve(minted, testkit.ApprovalFields{MintedFor: "app-host-01", Name: "MYAPP_JWT_SECRET",
		FromSHA256: strings.Repeat("a", 64), ToSHA256: strings.Repeat("c", 64)})
	f.remove(".mintmark/operator_signers")
	wantFail(t, f.verify(), CheckSignature, minted+".accept", "no operator signers")
}

// TestVerify_US4_SealedChangesInSummary: sealed files appear by path: added, changed, re-keyed,
// moved and deleted.
func TestVerify_US4_SealedChangesInSummary(t *testing.T) {
	f := newSealFixture(t)
	named := func(n string) {
		p := hand + n + ".env.sops"
		testkit.EncryptLines(t, f.r, p, strings.ToUpper(n)+"_TOKEN="+testkit.Canary(n))
		f.seal(p, testkit.SealFields{})
	}
	for _, n := range []string{"changed", "rekeyed", "moved", "deleted"} {
		named(n)
	}
	f.r.Commit("base")
	f.r.Branch("change")

	named("changed")
	f.r.Mv(hand+"moved.env.sops", hand+"renamed.env.sops")
	f.r.Mv(hand+"moved.env.sops.seal", hand+"renamed.env.sops.seal")
	f.remove(hand + "deleted.env.sops")
	f.remove(hand + "deleted.env.sops.seal")
	named("added")
	f.writeSops(
		testkit.Rule{PathRegex: `^hosts/app-host-01/hand/rekeyed`, Age: f.moreRecipients(t)},
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.rcpts})
	testkit.Rekey(t, f.r, hand+"rekeyed.env.sops", f.ageKey)

	res := f.verify("--base", "main")
	expectOKBase(t, res)
	expectSummary(t, res.Stdout,
		"changes since main (C):",
		"  added | sealed | "+hand+"added.env.sops",
		"  changed | sealed | "+hand+"changed.env.sops",
		"  re-keyed | sealed | "+hand+"rekeyed.env.sops",
		"  moved | sealed | "+hand+"renamed.env.sops, moved from "+hand+"moved.env.sops",
		"  deleted | sealed | was "+hand+"deleted.env.sops",
	)
}

// TestVerify_Review_ApprovalBesideBareFile: review finding: an approval beside a SOPS file with
// neither a receipt nor a seal says so, even when path arguments narrow the pairing check away,
// rather than claiming the file has a receipt.
func TestVerify_Review_ApprovalBesideBareFile(t *testing.T) {
	f := newSealFixture(t)
	sealed := hand + "mail.env.sops"
	f.handDotenv(sealed)
	f.seal(sealed, testkit.SealFields{})
	bare := hand + "bare.env.sops"
	f.handDotenv(bare)
	f.approve(bare, testkit.ApprovalFields{Path: bare, FromSHA256: strings.Repeat("a", 64), ToSHA256: strings.Repeat("b", 64)})
	res := f.verify(sealed)
	wantFail(t, res, CheckPairing, bare+".accept", "neither a receipt nor a seal")
	if strings.Contains(string(res.Stdout), "has a receipt") {
		t.Errorf("claims a receipt:\n%s", res.Stdout)
	}
}
