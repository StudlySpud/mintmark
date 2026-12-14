package verify

import (
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// replaceFixture: a base with MYAPP_DATA_KEY minted for app-host-01, either at app-host-01's path
// or, moved, at app-host-02's, and a change branch.
func replaceFixture(t *testing.T, rotation string, moved bool) (f *sealFixture, oldPath, from string) {
	t.Helper()
	f = newSealFixture(t)
	f.withHost2()
	f.signSops(f.op.Signer())
	oldPath = host1 + "MYAPP_DATA_KEY.env.sops"
	if moved {
		oldPath = host2 + "MYAPP_DATA_KEY.env.sops"
	}
	f.mintAt(oldPath, "MYAPP_DATA_KEY", testkit.Fields{Rotation: rotation})
	from = testkit.ContentHash(f.r.ReadFile(oldPath))
	f.commitBase()
	return f, oldPath, from
}

// remintFor2 mints MYAPP_DATA_KEY for app-host-02 at its path, with rotation rot.
func remintFor2(f *sealFixture, rot string) (p, to string) {
	f.t.Helper()
	p = host2 + "MYAPP_DATA_KEY.env.sops"
	f.mintAt(p, "MYAPP_DATA_KEY", testkit.Fields{MintedFor: "app-host-02", Rotation: rot, MintedAt: "2026-12-08T01:02:03Z"})
	return p, testkit.ContentHash(f.r.ReadFile(p))
}

// TestVerify_F46_Replacement: a secret new in the change replaces one gone from it, under the
// rule shared with accept (internal/rotation): at the old path, or, for a forbidden secret, with
// the same name under any host and service. The pair is judged as one secret.
func TestVerify_F46_Replacement(t *testing.T) {
	const msg = "MYAPP_DATA_KEY for app-host-02 is rotation: forbidden at main"

	t.Run("re-mint after a move, rotatable: rotated", func(t *testing.T) {
		f, old, _ := replaceFixture(t, "allowed", true)
		p, _ := remintFor2(f, "allowed")
		expectOKBase(t, f.verify("--base", "main"))
		v := f.run("main")
		expectChanges(t, v, "rotated app-host-02 MYAPP_DATA_KEY")
		if c := v.Changes[0]; c.Path != p || c.FromPath != old {
			t.Errorf("change %+v", c)
		}
	})
	t.Run("re-mint after a move, forbidden, no approval: fails", func(t *testing.T) {
		f, _, _ := replaceFixture(t, "forbidden", true)
		p, _ := remintFor2(f, "forbidden")
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, msg, "replaces MYAPP_DATA_KEY for app-host-01")
	})
	t.Run("forbidden, deleted and minted under another host: fails", func(t *testing.T) {
		f, old, _ := replaceFixture(t, "forbidden", false)
		f.remove(old)
		f.remove(old + ".mint")
		p, _ := remintFor2(f, "forbidden")
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, msg, "At main it is "+old)
	})
	t.Run("forbidden, deleted and minted under another host and a renamed service: fails", func(t *testing.T) {
		f, old, _ := replaceFixture(t, "forbidden", false)
		f.remove(old)
		f.remove(old + ".mint")
		p := "hosts/app-host-02/secrets/myapp2/MYAPP_DATA_KEY.env.sops"
		f.mintAt(p, "MYAPP_DATA_KEY", testkit.Fields{MintedFor: "app-host-02", Service: "myapp2", Rotation: "forbidden"})
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, msg, "At main it is "+old)
	})
	t.Run("forbidden, deleted and minted under another host, approved: passes", func(t *testing.T) {
		f, old, from := replaceFixture(t, "forbidden", false)
		f.remove(old)
		f.remove(old + ".mint")
		p, to := remintFor2(f, "forbidden")
		f.approve(p, testkit.ApprovalFields{MintedFor: "app-host-02", Name: "MYAPP_DATA_KEY", FromSHA256: from, ToSHA256: to, Reason: "moving the store"})
		expectOKBase(t, f.verify("--base", "main"))
		v := f.run("main")
		expectChanges(t, v, "rotated app-host-02 MYAPP_DATA_KEY")
		if c := v.Changes[0]; c.Approval == nil || c.Rotation != "forbidden" || c.FromPath != old {
			t.Errorf("change %+v", c)
		}
	})
	t.Run("approval naming the old host: fails", func(t *testing.T) {
		f, old, from := replaceFixture(t, "forbidden", false)
		f.remove(old)
		f.remove(old + ".mint")
		p, to := remintFor2(f, "forbidden")
		f.approve(p, testkit.ApprovalFields{MintedFor: "app-host-01", Name: "MYAPP_DATA_KEY", FromSHA256: from, ToSHA256: to})
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, "its minted_for is app-host-01")
	})
	t.Run("the old secret is still in the change: an addition", func(t *testing.T) {
		f, _, _ := replaceFixture(t, "forbidden", false)
		f.mintAt(host2+"other/MYAPP_DATA_KEY.env.sops", "MYAPP_DATA_KEY", testkit.Fields{MintedFor: "app-host-02", Rotation: "forbidden"})
		expectOKBase(t, f.verify("--base", "main"))
		expectChanges(t, f.run("main"), "added app-host-02 MYAPP_DATA_KEY")
	})
	t.Run("rotatable, deleted and minted under another host: a deletion and an addition", func(t *testing.T) {
		f, old, _ := replaceFixture(t, "allowed", false)
		f.remove(old)
		f.remove(old + ".mint")
		remintFor2(f, "allowed")
		expectOKBase(t, f.verify("--base", "main"))
		expectChanges(t, f.run("main"), "added app-host-02 MYAPP_DATA_KEY", "deleted app-host-01 MYAPP_DATA_KEY")
	})
}

// TestVerify_F46_ForbiddenStaysForbidden: a forbidden secret's new content whose receipt says
// rotation: allowed fails, even with a matching approval, so the protection cannot be dropped
// in an approved change and the next rotation go through unapproved.
func TestVerify_F46_ForbiddenStaysForbidden(t *testing.T) {
	f := newSealFixture(t)
	p := f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden"})
	from := testkit.ContentHash(f.r.ReadFile(p))
	f.commitBase()
	f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "allowed", MintedAt: "2026-12-08T01:02:03Z"})
	to := testkit.ContentHash(f.r.ReadFile(p))
	f.approve(p, testkit.ApprovalFields{FromSHA256: from, ToSHA256: to, Reason: "suspected leak"})
	expectFail(t, f.verify("--base", "main"), CheckRotation, p, "its new receipt says rotation: allowed", "stays forbidden")
}
