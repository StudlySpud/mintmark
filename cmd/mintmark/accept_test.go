package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/operator"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

const acceptSecret = "hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops"

// mintAt mints MYAPP_DATA_KEY with the minter key.
func (r *sealRepo) mintData(t *testing.T, rotation, at string) string {
	t.Helper()
	testkit.Encrypt(t, r.Repo, acceptSecret, "MYAPP_DATA_KEY", testkit.Canary("data"))
	testkit.Mint(t, r.Repo, acceptSecret, r.mintKey, testkit.Fields{Rotation: rotation, MintedAt: at})
	return testkit.ContentHash(r.ReadFile(acceptSecret))
}

func (r *sealRepo) accept(t *testing.T, args ...string) result {
	t.Helper()
	args[len(args)-1] = r.Path(args[len(args)-1]) // a file is named as in a shell, from the working directory
	res := mm(t, append([]string{"accept", "--repo", r.Dir, "--key", r.opKey.Private}, args...)...)
	testkit.CheckNoLeak(t, []byte(res.stdout), []byte(res.stderr))
	return res
}

// TestAccept_US4_1_ForbiddenChange: scenario 1: accept shows the identity, both hashes and both
// receipt times, and writes an approval in the F83 format that ssh-keygen verifies; verify
// --base then passes.
func TestAccept_US4_1_ForbiddenChange(t *testing.T) {
	r := newSealRepo(t)
	from := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r.Commit("base")
	r.Branch("change")
	to := r.mintData(t, "forbidden", "2026-12-08T01:02:03Z")

	res := r.accept(t, "--reason", "suspected leak", "--yes", acceptSecret)
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	for _, want := range []string{"MYAPP_DATA_KEY minted for app-host-01", "rotation: forbidden at refs/heads/main",
		from, to, "2026-12-03T04:05:06Z", "2026-12-08T01:02:03Z", "wrote " + acceptSecret + ".accept"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("output does not show %q:\n%s", want, res.stdout)
		}
	}
	a := string(r.ReadFile(acceptSecret + ".accept"))
	for _, want := range []string{"mintmark-accept/v1\nminted_for: app-host-01\nname: MYAPP_DATA_KEY\n",
		"from_sha256: " + from + "\nto_sha256: " + to + "\nreason: suspected leak\naccepted_by: alice\naccepted_at: "} {
		if !strings.Contains(a, want) {
			t.Errorf("approval lacks %q:\n%s", want, a)
		}
	}
	m, sig, _ := strings.Cut(a, "\n\n")
	dir := t.TempDir()
	r.writeTemp(t, filepath.Join(dir, "m"), m+"\n")
	r.writeTemp(t, filepath.Join(dir, "m.sig"), sig)
	if err := sshVerify(t, r.opKey.PublicKey, "alice", "mintmark-accept/v1", filepath.Join(dir, "m"), filepath.Join(dir, "m.sig")); err != nil {
		t.Errorf("ssh-keygen -Y verify: %v", err)
	}
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 {
		t.Errorf("verify --base: exit %d:\n%s", v.Code, v.Stdout)
	}
}

// TestAccept_ReasonPrompt: without --reason the reason is asked on the terminal, then the plan
// is confirmed; with no terminal and no --reason it cannot run.
func TestAccept_ReasonPrompt(t *testing.T) {
	r := newSealRepo(t)
	r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r.Commit("base")
	r.Branch("change")
	r.mintData(t, "forbidden", "2026-12-08T01:02:03Z")

	var out, errOut bytes.Buffer
	io := &operator.IO{Stdin: strings.NewReader("key rotated after an audit\ny\n"), Stdout: &out, Stderr: &errOut,
		IsTerminal: func() bool { return true }, Getenv: func(string) string { return "" }}
	code := operator.Accept(io, operator.AcceptOptions{Repo: r.Dir, Key: r.opKey.Private, File: r.Path(acceptSecret)})
	if code != 0 {
		t.Fatalf("exit %d:\n%s%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "Reason (") || !strings.Contains(out.String(), "Proceed? [y/N]") {
		t.Errorf("prompts not shown:\n%s", out.String())
	}
	if !strings.Contains(string(r.ReadFile(acceptSecret+".accept")), "reason: key rotated after an audit\n") {
		t.Errorf("reason not kept:\n%s", r.ReadFile(acceptSecret+".accept"))
	}

	res := r.accept(t, acceptSecret) // tests have no terminal
	if res.code != 2 || !strings.Contains(res.stderr, "--reason") {
		t.Errorf("no terminal, no --reason: exit %d:\n%s", res.code, res.stderr)
	}
	res = r.accept(t, "--reason", " padded", "--yes", acceptSecret)
	if res.code != 2 || !strings.Contains(res.stderr, "reason") {
		t.Errorf("bad reason: exit %d:\n%s", res.code, res.stderr)
	}
}

// TestAccept_RefusesWhenNotNeeded: unchanged, new, or an ordinary rotation of an allowed secret
// needs no approval; nothing is written.
func TestAccept_RefusesWhenNotNeeded(t *testing.T) {
	r := newSealRepo(t)
	r.mintData(t, "allowed", "2026-12-03T04:05:06Z")
	r.Commit("base")
	r.Branch("change")
	for name, setup := range map[string]func(){
		"unchanged":        func() {},
		"allowed rotation": func() { r.mintData(t, "allowed", "2026-12-08T01:02:03Z") },
	} {
		t.Run(name, func(t *testing.T) {
			setup()
			res := r.accept(t, "--reason", "test", "--yes", acceptSecret)
			if res.code != 1 || !strings.Contains(res.stderr, "Nothing was written") {
				t.Errorf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
			}
			if r.exists(acceptSecret + ".accept") {
				t.Error("an approval was written")
			}
		})
	}
	other := "hosts/app-host-01/secrets/myapp/MYAPP_NEW.env.sops"
	testkit.Encrypt(t, r.Repo, other, "MYAPP_NEW", testkit.Canary("new"))
	testkit.Mint(t, r.Repo, other, r.mintKey, testkit.Fields{})
	if res := r.accept(t, "--reason", "test", "--yes", other); res.code != 1 || !strings.Contains(res.stderr, "not at refs/heads/main") {
		t.Errorf("new secret: exit %d:\n%s", res.code, res.stderr)
	}
}

// TestAccept_US4_6_Rollback: scenario 6: rolling back to an older receipt is approved from the
// current content to the older one, and verify accepts the approval as well-formed.
func TestAccept_US4_6_Rollback(t *testing.T) {
	r := newSealRepo(t)
	r.mintData(t, "allowed", "2026-12-03T04:05:06Z")
	old, oldReceipt := r.ReadFile(acceptSecret), r.ReadFile(acceptSecret+".mint")
	r.Commit("old")
	cur := r.mintData(t, "allowed", "2026-12-08T01:02:03Z")
	r.Commit("base")
	r.Branch("rollback")
	r.WriteFile(acceptSecret, old)
	r.WriteFile(acceptSecret+".mint", oldReceipt)

	res := r.accept(t, "--reason", "roll back a bad value", "--yes", acceptSecret)
	if res.code != 0 || !strings.Contains(res.stdout, "rollback") {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	a := string(r.ReadFile(acceptSecret + ".accept"))
	if !strings.Contains(a, "from_sha256: "+cur+"\nto_sha256: "+testkit.ContentHash(old)+"\n") {
		t.Errorf("rollback approval is not from the current content to the older:\n%s", a)
	}
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Errorf("verify: exit %d:\n%s", v.Code, v.Stdout)
	}
	// CI labels the rollback with the secret's own rotation (final M6 review L2).
	if v := testkit.Verify(t, r.Dir, "--base", "refs/heads/main"); v.Code != 0 ||
		!strings.Contains(string(v.Stdout), "ROTATED (rotation: allowed, approved: roll back a bad value)") {
		t.Errorf("verify --base: exit %d:\n%s", v.Code, v.Stdout)
	}
}

// TestAccept_US4_7_SealedFile: scenario 7: an approval for a sealed file names its path.
func TestAccept_US4_7_SealedFile(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "mail.env.sops"
	r.handDotenv(t, p, "SMTP_PASSWORD")
	testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice", SealedAt: "2026-12-01T00:00:00Z"})
	old, oldSeal := r.ReadFile(p), r.ReadFile(p+".seal")
	r.Commit("old")
	r.handDotenv(t, p, "SMTP_PASSWORD")
	testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice", SealedAt: "2026-12-05T00:00:00Z"})
	r.Commit("base")
	r.Branch("rollback")
	r.WriteFile(p, old)
	r.WriteFile(p+".seal", oldSeal)

	res := r.accept(t, "--reason", "restore the old relay password", "--yes", p)
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	a := string(r.ReadFile(p + ".accept"))
	if !strings.HasPrefix(a, "mintmark-accept/v1\npath: "+p+"\nfrom_sha256: ") || strings.Contains(a, "minted_for") {
		t.Errorf("sealed-file approval:\n%s", a)
	}
}

func (r *sealRepo) writeTemp(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (r *sealRepo) exists(rel string) bool {
	_, err := os.Stat(r.Path(rel))
	return err == nil
}

// TestAccept_F46_Replacement: accept finds the secret a new file replaces under the rule verify
// uses (internal/rotation): a forbidden secret deleted from app-host-01 and minted again for
// app-host-02 in the same change. Its plan says what is replaced, its approval names the new
// identity, and verify --base then passes. A replacement whose receipt drops to rotation: allowed
// is refused, writing nothing.
func TestAccept_F46_Replacement(t *testing.T) {
	const moved = "hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops"
	setup := func(t *testing.T, rotation string) (*sealRepo, string, string) {
		r := newSealRepo(t)
		from := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
		r.Commit("base")
		r.Branch("change")
		for _, p := range []string{acceptSecret, acceptSecret + ".mint"} {
			if err := os.Remove(r.Path(p)); err != nil {
				t.Fatal(err)
			}
		}
		testkit.Encrypt(t, r.Repo, moved, "MYAPP_DATA_KEY", testkit.Canary("data2"))
		testkit.Mint(t, r.Repo, moved, r.mintKey, testkit.Fields{MintedFor: "app-host-02", Rotation: rotation, MintedAt: "2026-12-08T01:02:03Z"})
		return r, from, testkit.ContentHash(r.ReadFile(moved))
	}

	t.Run("forbidden", func(t *testing.T) {
		r, from, to := setup(t, "forbidden")
		if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 1 {
			t.Fatalf("verify --base before the approval: exit %d, want 1\n%s", v.Code, v.Stdout)
		}
		res := r.accept(t, "--reason", "moving the store", "--yes", moved)
		if res.code != 0 {
			t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
		}
		if !strings.Contains(res.stdout, "replaces MYAPP_DATA_KEY for app-host-01 at "+acceptSecret) {
			t.Errorf("the plan does not say what the file replaces:\n%s", res.stdout)
		}
		a := string(r.ReadFile(moved + ".accept"))
		if !strings.Contains(a, "minted_for: app-host-02\nname: MYAPP_DATA_KEY\nfrom_sha256: "+from+"\nto_sha256: "+to+"\n") {
			t.Errorf("approval:\n%s", a)
		}
		if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 {
			t.Errorf("verify --base: exit %d:\n%s%s", v.Code, v.Stdout, v.Stderr)
		}
	})
	t.Run("dropped to allowed", func(t *testing.T) {
		r, _, _ := setup(t, "allowed")
		res := r.accept(t, "--reason", "moving the store", "--yes", moved)
		if res.code != 1 || !strings.Contains(res.stderr+res.stdout, "stays forbidden") {
			t.Errorf("exit %d, want 1 saying it stays forbidden:\n%s%s", res.code, res.stdout, res.stderr)
		}
		if r.exists(moved + ".accept") {
			t.Error("an approval was written")
		}
	})
}

// TestAccept_US6_Deletion: given a forbidden secret this change deletes, accept shows that its
// data becomes unreadable and writes the deletion approval at its derived path, which ssh-keygen
// verifies under mintmark-delete/v1 and with which verify --base passes; --dry-run writes
// nothing; an allowed secret needs none; mintmark sign --all-approvals re-signs it.
func TestAccept_US6_Deletion(t *testing.T) {
	r := newSealRepo(t)
	hash := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r.Commit("base")
	r.Branch("change")
	for _, p := range []string{acceptSecret, acceptSecret + ".mint"} {
		if err := os.Remove(r.Path(p)); err != nil {
			t.Fatal(err)
		}
	}
	const out = ".mintmark/deleted/app-host-01/MYAPP_DATA_KEY.delete"
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 1 {
		t.Fatalf("verify --base before the approval: exit %d\n%s", v.Code, v.Stdout)
	}
	if res := r.accept(t, "--reason", "service retired", "--dry-run", acceptSecret); res.code != 0 || r.exists(out) {
		t.Fatalf("dry run: exit %d, wrote %v:\n%s%s", res.code, r.exists(out), res.stdout, res.stderr)
	}
	res := r.accept(t, "--reason", "service retired", "--yes", acceptSecret)
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	for _, want := range []string{"deletion approval for MYAPP_DATA_KEY minted for app-host-01", "rotation: forbidden",
		"the data MYAPP_DATA_KEY protects becomes unreadable", hash, "wrote " + out} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("output does not show %q:\n%s", want, res.stdout)
		}
	}
	d := string(r.ReadFile(out))
	if !strings.HasPrefix(d, "mintmark-delete/v1\nminted_for: app-host-01\nname: MYAPP_DATA_KEY\nservice: myapp\ndeleted_sha256: "+hash+
		"\nreason: service retired\naccepted_by: alice\naccepted_at: ") {
		t.Errorf("deletion approval:\n%s", d)
	}
	m, sig, _ := strings.Cut(d, "\n\n")
	dir := t.TempDir()
	r.writeTemp(t, filepath.Join(dir, "m"), m+"\n")
	r.writeTemp(t, filepath.Join(dir, "m.sig"), sig)
	if err := sshVerify(t, r.opKey.PublicKey, "alice", "mintmark-delete/v1", filepath.Join(dir, "m"), filepath.Join(dir, "m.sig")); err != nil {
		t.Errorf("ssh-keygen -Y verify: %v", err)
	}
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 || !strings.Contains(string(v.Stdout), "APPROVED DELETION") {
		t.Errorf("verify --base: exit %d:\n%s", v.Code, v.Stdout)
	}

	before := string(r.ReadFile(out))
	s := mm(t, "sign", "--repo", r.Dir, "--key", r.opKey.Private, "--yes", "--all-approvals")
	if s.code != 0 || !strings.Contains(s.stdout, "wrote "+out) {
		t.Fatalf("sign --all-approvals: exit %d\n%s%s", s.code, s.stdout, s.stderr)
	}
	after := string(r.ReadFile(out))
	bm, _, _ := strings.Cut(before, "\n\n")
	am, _, _ := strings.Cut(after, "\n\n")
	if bm != am {
		t.Errorf("re-signing changed the fields:\n%s\n---\n%s", bm, am)
	}
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 {
		t.Errorf("verify --base after re-signing: exit %d:\n%s", v.Code, v.Stdout)
	}

	// A tampered deletion approval is not re-signed (phase 7 review I1).
	r.WriteFile(out, []byte(strings.Replace(after, "reason: service retired", "reason: service gone", 1)))
	s = mm(t, "sign", "--repo", r.Dir, "--key", r.opKey.Private, "--yes", "--all-approvals")
	if s.code == 0 || !strings.Contains(s.stdout+s.stderr, "its signature is not valid") {
		t.Errorf("sign re-signed a tampered deletion approval: exit %d\n%s%s", s.code, s.stdout, s.stderr)
	}
}

// TestAccept_US6_DeletionNotNeeded: deleting an allowed secret needs no approval; nothing is
// written.
func TestAccept_US6_DeletionNotNeeded(t *testing.T) {
	r := newSealRepo(t)
	r.mintData(t, "allowed", "2026-12-03T04:05:06Z")
	r.Commit("base")
	r.Branch("change")
	os.Remove(r.Path(acceptSecret))
	os.Remove(r.Path(acceptSecret + ".mint"))
	res := r.accept(t, "--reason", "test", "--yes", acceptSecret)
	if res.code != 1 || !strings.Contains(res.stderr, "needs no approval") || r.exists(".mintmark/deleted") {
		t.Errorf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
}

// TestAccept_Review7_L1_FolderGone: retiring a service usually removes its whole folder; accept
// still writes the deletion approval, and verify --base then passes.
func TestAccept_Review7_L1_FolderGone(t *testing.T) {
	r := newSealRepo(t)
	r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r.Commit("base")
	r.Branch("change")
	dir := filepath.Dir(r.Path(acceptSecret))
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	res := r.accept(t, "--reason", "service retired", "--yes", acceptSecret)
	if res.code != 0 || !r.exists(".mintmark/deleted/app-host-01/MYAPP_DATA_KEY.delete") {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Errorf("accept made the removed folder again")
	}
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 {
		t.Errorf("verify --base: exit %d:\n%s", v.Code, v.Stdout)
	}
}

// TestAccept_Review9_M1_DeletionKeepsIndex: the operator guide's deletion runbook, followed as
// written in a repository with a secrets index: delete the file and its receipt, run accept,
// and it ends with exit 0, the index no longer listing the file, and verify --base passing.
func TestAccept_Review9_M1_DeletionKeepsIndex(t *testing.T) {
	const ix = "hosts/app-host-01/secrets/mintmark.index"
	r := newSealRepo(t)
	r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	wantCode(t, r.index(t, "hosts/app-host-01/secrets"), exitOK, "index")
	r.Commit("base")
	r.Branch("change")
	for _, p := range []string{acceptSecret, acceptSecret + ".mint"} {
		if err := os.Remove(r.Path(p)); err != nil {
			t.Fatal(err)
		}
	}
	res := r.accept(t, "--reason", "service retired", "--yes", acceptSecret)
	if res.code != 0 || !strings.Contains(res.stdout, "updated "+ix) {
		t.Fatalf("accept: exit %d, want 0 and %q:\n%s%s", res.code, "updated "+ix, res.stdout, res.stderr)
	}
	if _, listed := r.indexLines(t, ix)["myapp/MYAPP_DATA_KEY.env.sops"]; listed {
		t.Error("the index still lists the deleted file")
	}
	if v := testkit.Verify(t, r.Dir, "--base", "refs/heads/main"); v.Code != 0 {
		t.Errorf("verify --base: exit %d:\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
}

// TestAccept_FinalReview_R2_RollbackKeepsIndex: the rollback runbook in a repository with a
// secrets index: restore the older file and receipt from history, accept, and the index is
// brought up to date (updated <index>), so accept ends with verify and verify --base passing.
func TestAccept_FinalReview_R2_RollbackKeepsIndex(t *testing.T) {
	const ix = "hosts/app-host-01/secrets/mintmark.index"
	r := newSealRepo(t)
	r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	old, oldReceipt := r.ReadFile(acceptSecret), r.ReadFile(acceptSecret+".mint")
	wantCode(t, r.index(t, "hosts/app-host-01/secrets"), exitOK, "index")
	r.Commit("old")
	r.mintData(t, "forbidden", "2026-12-08T01:02:03Z")
	wantCode(t, r.index(t, "hosts/app-host-01/secrets"), exitOK, "index")
	r.Commit("base")
	r.Branch("rollback")
	r.WriteFile(acceptSecret, old)
	r.WriteFile(acceptSecret+".mint", oldReceipt)
	res := r.accept(t, "--reason", "roll back a bad value", "--yes", acceptSecret)
	if res.code != 0 || !strings.Contains(res.stdout, "updated "+ix) {
		t.Fatalf("accept: exit %d, want 0 and %q:\n%s%s", res.code, "updated "+ix, res.stdout, res.stderr)
	}
	if got := r.indexLines(t, ix)["myapp/MYAPP_DATA_KEY.env.sops"]; got != testkit.ContentHash(old) {
		t.Errorf("the index lists %s, want the restored file's hash", got)
	}
	if v := testkit.Verify(t, r.Dir, "--base", "refs/heads/main"); v.Code != 0 {
		t.Errorf("verify --base: exit %d:\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
}

// TestAccept_FinalReview_R3_DeletionRemovesLeftover: deleting a forbidden secret that was once
// rotated with an approval: the runbook deletes the file and its receipt, and accept removes the
// .accept left beside it (listed in its plan), so it ends with verify --base passing.
func TestAccept_FinalReview_R3_DeletionRemovesLeftover(t *testing.T) {
	r := newSealRepo(t)
	r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r.Commit("first")
	r.mintData(t, "forbidden", "2026-12-08T01:02:03Z")
	wantCode(t, r.accept(t, "--reason", "suspected leak", "--yes", acceptSecret), exitOK, "accept the rotation")
	r.Commit("base")
	r.Branch("change")
	for _, p := range []string{acceptSecret, acceptSecret + ".mint"} {
		if err := os.Remove(r.Path(p)); err != nil {
			t.Fatal(err)
		}
	}
	res := r.accept(t, "--reason", "service retired", "--yes", acceptSecret)
	if res.code != 0 || !strings.Contains(res.stdout, "removed "+acceptSecret+".accept") {
		t.Fatalf("accept: exit %d, want 0 and the .accept removed:\n%s%s", res.code, res.stdout, res.stderr)
	}
	if r.exists(acceptSecret + ".accept") {
		t.Error("the leftover .accept is still there")
	}
	if v := testkit.Verify(t, r.Dir, "--base", "refs/heads/main"); v.Code != 0 {
		t.Errorf("verify --base: exit %d:\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
}

// sealedRollback commits p at the base, then brings an older sealed version of it.
func (r *sealRepo) sealedRollback(t *testing.T, p string) {
	t.Helper()
	at := func(when string) {
		r.handDotenv(t, p, "SMTP_PASSWORD")
		testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice", SealedAt: when})
	}
	at("2026-12-06T09:10:11Z")
	r.Commit("base")
	r.Branch("change")
	at("2026-12-05T09:10:11Z")
}

// TestAccept_FR015_AnyPath: a rollback of a sealed file is approved whatever the file is called,
// and verify --base accepts the approval.
func TestAccept_FR015_AnyPath(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "mail v2 (café).env.sops"
	r.sealedRollback(t, p)
	if res := r.accept(t, "--reason", "restoring the old password", "--yes", p); res.code != 0 {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 {
		t.Errorf("verify --base: exit %d:\n%s", v.Code, v.Stdout)
	}
}

// TestAccept_FR015_UnusablePath: a path an approval cannot hold is refused before anything is
// signed or written.
func TestAccept_FR015_UnusablePath(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "mail\u202ev2.env.sops"
	r.sealedRollback(t, p)
	res := r.accept(t, "--reason", "x", "--yes", p)
	if res.code != 2 || !strings.Contains(res.stderr, "U+202E") || !strings.Contains(res.stderr, "Nothing was written") {
		t.Errorf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	if strings.Contains(res.stdout, "Plan:") || r.exists(p+".accept") {
		t.Errorf("it went on past the path:\n%s", res.stdout)
	}
}

// TestHints_FR015_Quoted: every command verify suggests for a path with a space can be pasted.
func TestHints_FR015_Quoted(t *testing.T) {
	const dir = "hosts/app-host-01/my app"
	want := func(t *testing.T, r *sealRepo, cmd string, args ...string) {
		t.Helper()
		if v := testkit.Verify(t, r.Dir, args...); v.Code != 1 || !strings.Contains(string(v.Stdout)+string(v.Stderr), cmd) {
			t.Errorf("exit %d, want %q:\n%s%s", v.Code, cmd, v.Stdout, v.Stderr)
		}
	}
	t.Run("seal", func(t *testing.T) {
		r := newSealRepo(t)
		r.handDotenv(t, dir+"/mail.env.sops", "SMTP_PASSWORD")
		want(t, r, "mintmark seal '"+dir+"/mail.env.sops'")
	})
	t.Run("index", func(t *testing.T) {
		r := newSealRepo(t)
		r.handDotenv(t, dir+"/mail.env.sops", "SMTP_PASSWORD")
		testkit.Seal(t, r.Repo, dir+"/mail.env.sops", r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
		r.WriteFile(dir+"/mintmark.index", nil)
		want(t, r, "mintmark index '"+dir+"'")
	})
	t.Run("accept", func(t *testing.T) {
		r := newSealRepo(t)
		p := dir + "/MYAPP_DATA_KEY.env.sops"
		mint := func(at string) {
			testkit.Encrypt(t, r.Repo, p, "MYAPP_DATA_KEY", testkit.Canary("data"))
			testkit.Mint(t, r.Repo, p, r.mintKey, testkit.Fields{Rotation: "forbidden", MintedAt: at})
		}
		mint("2026-12-03T04:05:06Z")
		r.Commit("base")
		r.Branch("change")
		mint("2026-12-08T01:02:03Z")
		want(t, r, "mintmark accept '"+p+"'", "--base", "main")
	})
}
