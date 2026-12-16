package verify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// deletedForbidden commits a base with a rotation: forbidden MYAPP_DATA_KEY and an allowed
// secret, then deletes the forbidden one in the change. It returns its path and content hash.
func (f *sealFixture) deletedForbidden() (p, hash string) {
	f.t.Helper()
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	p = f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden"})
	hash = testkit.ContentHash(f.r.ReadFile(p))
	f.commitBase()
	f.remove(p)
	f.remove(p + ".mint")
	return p, hash
}

func (f *sealFixture) approveDeletion(d testkit.DeletionFields) string {
	f.t.Helper()
	if d.MintedFor == "" {
		d.MintedFor = "app-host-01"
	}
	if d.Name == "" {
		d.Name = "MYAPP_DATA_KEY"
	}
	if d.AcceptedBy == "" {
		d.AcceptedBy = "alice"
	}
	return testkit.ApproveDeletion(f.t, f.r, f.op.Signer(), d)
}

// TestVerify_US6_AC1_AC2_Deletion: deleting a forbidden secret fails without a deletion approval,
// naming mintmark accept; with a matching one it passes, listed first with its reason, and the
// JSON names the kind deleted_approved.
func TestVerify_US6_AC1_AC2_Deletion(t *testing.T) {
	f := newSealFixture(t)
	p, hash := f.deletedForbidden()
	res := f.verify("--base", "main")
	expectFail(t, res, CheckRotation, p, "mintmark accept "+p, ".mintmark/deleted/app-host-01/MYAPP_DATA_KEY.delete",
		`Runbook: docs/operator-guide.md, "Deleting a forbidden secret or retiring a service".`)

	f.approveDeletion(testkit.DeletionFields{DeletedSHA256: hash, Reason: "service retired"})
	res = f.verify("--base", "main")
	expectOKBase(t, res)
	expectSummary(t, res.Stdout, "changes since main (C):",
		"  APPROVED DELETION (rotation: forbidden, by alice: service retired) | app-host-01 | MYAPP_DATA_KEY | was "+p)
	res = f.verify("--base", "main", "--json")
	var j struct {
		Changes []struct {
			Kind     string       `json:"kind"`
			Approval *ApprovalRef `json:"approval"`
		} `json:"changes"`
	}
	if err := json.Unmarshal(res.Stdout, &j); err != nil || len(j.Changes) != 1 || j.Changes[0].Kind != KindDeletedApproved ||
		j.Changes[0].Approval == nil || j.Changes[0].Approval.AcceptedBy != "alice" {
		t.Fatalf("json: %v\n%s", err, res.Stdout)
	}
}

// TestVerify_US6_AC3_Mismatch: a deletion approval for another host or name (so at another
// path), another content hash, or signed by a key the base does not trust, does not pass.
func TestVerify_US6_AC3_Mismatch(t *testing.T) {
	t.Run("minted_for", func(t *testing.T) {
		f := newSealFixture(t)
		p, hash := f.deletedForbidden()
		f.approveDeletion(testkit.DeletionFields{MintedFor: "app-host-02", DeletedSHA256: hash})
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, "mintmark accept")
	})
	t.Run("name", func(t *testing.T) {
		f := newSealFixture(t)
		p, hash := f.deletedForbidden()
		f.approveDeletion(testkit.DeletionFields{Name: "MYAPP_OTHER", DeletedSHA256: hash})
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, "mintmark accept")
	})
	t.Run("deleted_sha256", func(t *testing.T) {
		f := newSealFixture(t)
		p, _ := f.deletedForbidden()
		f.approveDeletion(testkit.DeletionFields{DeletedSHA256: strings.Repeat("0", 64)})
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, "does not match")
	})
	t.Run("key not trusted at the base", func(t *testing.T) {
		f := newSealFixture(t)
		_, hash := f.deletedForbidden()
		stranger := testkit.NewOperatorKey(t)
		d := testkit.ApproveDeletion(t, f.r, stranger.Signer(), testkit.DeletionFields{MintedFor: "app-host-01",
			Name: "MYAPP_DATA_KEY", DeletedSHA256: hash, AcceptedBy: "alice"})
		expectFail(t, f.verify("--base", "main"), CheckSignature, d)
	})
	t.Run("signed under the approval namespace", func(t *testing.T) {
		f := newSealFixture(t)
		_, hash := f.deletedForbidden()
		d := testkit.ApproveDeletion(t, f.r, f.op.Signer(), testkit.DeletionFields{MintedFor: "app-host-01",
			Name: "MYAPP_DATA_KEY", DeletedSHA256: hash, AcceptedBy: "alice", Namespace: testkit.NSAccept})
		expectFail(t, f.verify("--base", "main"), CheckSignature, d)
	})
}

// TestVerify_US6_Others: a deleted allowed secret needs no approval; a forbidden secret deleted
// and replaced in the same change is a rotation, not a deletion; an inert deletion approval
// passes; a misplaced or malformed .delete fails check 1 (deletion).
func TestVerify_US6_Others(t *testing.T) {
	t.Run("allowed deleted", func(t *testing.T) {
		f := newSealFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.commitBase()
		f.remove(p)
		f.remove(p + ".mint")
		expectOKBase(t, f.verify("--base", "main"))
	})
	t.Run("replaced in the same change", func(t *testing.T) {
		f := newSealFixture(t)
		p, hash := f.deletedForbidden()
		f.mintAt(host1+"moved/MYAPP_DATA_KEY.env.sops", "MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden"})
		f.approveDeletion(testkit.DeletionFields{DeletedSHA256: hash})
		res := f.verify("--base", "main")
		if res.Code != 1 || !strings.Contains(string(res.Stdout), "FAILED rotation") || strings.Contains(string(res.Stdout), "APPROVED DELETION") {
			t.Fatalf("a replacement must be judged as a rotation (%s):\n%s", p, res.Stdout)
		}
	})
	t.Run("inert", func(t *testing.T) {
		f := newSealFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.commitBase()
		f.approveDeletion(testkit.DeletionFields{Name: "MYAPP_GONE_LONG_AGO", DeletedSHA256: strings.Repeat("1", 64)})
		expectOKBase(t, f.verify("--base", "main"))
		if res := f.verify(); res.Code != 0 { // and without --base: check 1 only
			t.Errorf("without --base: exit %d\n%s", res.Code, res.Stdout)
		}
	})
	t.Run("misplaced", func(t *testing.T) {
		f := newSealFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		d := f.approveDeletion(testkit.DeletionFields{DeletedSHA256: strings.Repeat("1", 64), Path: host1 + "MYAPP_DATA_KEY.delete"})
		expectFail(t, f.verify(), CheckDeletion, d, ".mintmark/deleted/app-host-01/MYAPP_DATA_KEY.delete")
	})
	t.Run("malformed", func(t *testing.T) {
		f := newSealFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.r.WriteFile(".mintmark/deleted/app-host-01/MYAPP_DATA_KEY.delete", []byte("mintmark-delete/v1\nname: x\n"))
		expectFail(t, f.verify(), CheckDeletion, ".mintmark/deleted/app-host-01/MYAPP_DATA_KEY.delete")
		f.r.WriteFile(".mintmark/deleted/README.md", []byte("notes\n"))
		f.remove(".mintmark/deleted/app-host-01/MYAPP_DATA_KEY.delete")
		expectFail(t, f.verify(), CheckDeletion, ".mintmark/deleted/README.md")
	})
}
