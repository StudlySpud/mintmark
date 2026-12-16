package verify

import (
	"os"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// Regression tests for the milestone 2 code review (T056). Each names the rule it guards.

// A SOPS file over the 1 MiB bound keeps its metadata at the end, past what is read of its head.
// It must still be recognised as SOPS and fail pairing, whatever its name (F14 check 1, R10).
func TestVerify_Review_F14_1_LargeSOPSFileIsSeen(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	var b strings.Builder
	for b.Len() < 2<<20 {
		b.WriteString("key: ENC[AES256_GCM,data:QUJD,iv:QUJDREVGR0hJSktMTU5PUA==,tag:QUJDREVGR0hJSktMTU5PUA==,type:str]\n")
	}
	b.WriteString("sops:\n    mac: ENC[AES256_GCM,data:QUJD,iv:QUJD,tag:QUJD,type:str]\n    version: 3.13.3\n")
	f.r.WriteFile("config/app.yaml", []byte(b.String()))
	expectFail(t, f.verify(), CheckPairing, "config/app.yaml", "neither a receipt nor a seal")
	// The same from the base: a large file there is read the same way.
	f.commitBase()
	f.r.Git("rm", "-q", "config/app.yaml")
	expectOKBase(t, f.verify("--base", "main"))
}

// Two receipts for one identity: the summary still follows the failure, and JSON says the
// rotation check ran with the changes it found (verify-cli contract).
func TestVerify_Review_F14_7_CollisionKeepsSummary(t *testing.T) {
	f := newFixture(t)
	f.withHost2()
	f.mint("MYAPP_DB_KEY", testkit.Fields{})
	f.commitBase()
	f.mintAt(host2+"MYAPP_DB_KEY.env.sops", "MYAPP_DB_KEY", testkit.Fields{})
	f.mint("MYAPP_NEW", testkit.Fields{})
	res := f.verify("--base", "main")
	expectFail(t, res, CheckRotation, host2+"MYAPP_DB_KEY.env.sops", "collides with")
	if !strings.Contains(string(res.Stdout), "changes since main") {
		t.Errorf("no summary after the collision:\n%s", res.Stdout)
	}
	v := f.run("main")
	if v.RotationCheck != "done" || v.Changes == nil {
		t.Errorf("rotation check %q, changes %v: want done, with the changes found", v.RotationCheck, v.Changes)
	}
}

// A trust-file symlink pointed somewhere else is a changed trust file (F59).
func TestVerify_Review_F59_SymlinkRetargeted(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	if err := os.Symlink("a", f.r.Path(".mintmark/link")); err != nil {
		t.Fatal(err)
	}
	f.commitBase()
	os.Remove(f.r.Path(".mintmark/link"))
	if err := os.Symlink("b", f.r.Path(".mintmark/link")); err != nil {
		t.Fatal(err)
	}
	expectFail(t, f.verify("--base", "main"), CheckTrustFiles, ".mintmark/link", "modifies it")
}

// A trust file too large to compare is reported without blaming the change for its size.
func TestVerify_Review_F59_OversizedTrustFileUnchanged(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.r.WriteFile(".mintmark/big", []byte(strings.Repeat("x", 2<<20)))
	f.commitBase()
	res := f.verify("--base", "main")
	expectFail(t, res, CheckTrustFiles, ".mintmark/big", "larger than 1 MiB, too large to compare")
	if strings.Contains(string(res.Stdout), "This change makes") {
		t.Errorf("blames the change for a size it did not change:\n%s", res.Stdout)
	}
}

// A deleted secret is forbidden if any receipt for it at the base says so, as for a rotation
// (F47: forbidden deletions are listed first, marked).
func TestVerify_Review_F47_DeletionForbiddenByAnyBaseReceipt(t *testing.T) {
	f := newFixture(t)
	f.withHost2()
	p := f.mint("MYAPP_DB_KEY", testkit.Fields{}) // allowed, sorts first
	q := host2 + "MYAPP_DB_KEY.env.sops"
	f.mintAt(q, "MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"}) // same identity, forbidden
	f.commitBase()
	for _, x := range []string{p, p + ".mint", q, q + ".mint"} {
		f.remove(x)
	}
	res := f.verify("--base", "main")
	expectFail(t, res, CheckRotation, p, "mintmark accept "+p) // and needs a deletion approval (F47, US6)
	if !strings.Contains(string(res.Stdout), "DELETED (rotation: forbidden)") {
		t.Errorf("the deletion is not marked forbidden:\n%s", res.Stdout)
	}
}
