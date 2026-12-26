package main

import (
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// editPTY runs the built mintmark edit under a pseudo-terminal, as an operator types it, with an
// editor that writes content (nil: changes nothing). The transcript is checked for every canary.
func (r *sealRepo) editPTY(t *testing.T, content []byte, withAgeKey bool, p string) testkit.PTYResult {
	t.Helper()
	env := []string{"EDITOR=" + testkit.EditorScript(t, content)}
	if withAgeKey {
		env = append(env, "SOPS_AGE_KEY_FILE="+r.opAge)
	}
	return testkit.RunPTY(t, r.Dir, env, "", testkit.Binary(t), "edit", "--key", r.opKey.Private, p)
}

// TestEdit_US5_6_ChangedAndUnchanged: scenario 6: a changed value is re-encrypted by sops edit
// and sealed again, and verify passes; an editor that changes nothing leaves file and seal
// byte-identical.
func TestEdit_US5_6_ChangedAndUnchanged(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "mail.env.sops"
	r.handDotenv(t, p, "SMTP_PASSWORD")
	testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	file, sealBytes := string(r.ReadFile(p)), string(r.ReadFile(p+".seal"))

	res := r.editPTY(t, nil, true, p)
	if res.ExitCode != 0 || !strings.Contains(string(res.Transcript), "unchanged") {
		t.Fatalf("unchanged edit: exit %d\n%s", res.ExitCode, res.Transcript)
	}
	if string(r.ReadFile(p)) != file || string(r.ReadFile(p+".seal")) != sealBytes {
		t.Error("an edit that changed nothing changed the file or its seal")
	}

	res = r.editPTY(t, []byte("SMTP_PASSWORD="+testkit.Canary("new")+"\nSMTP_USER="+testkit.Canary("user")+"\n"), true, p)
	if res.ExitCode != 0 || !strings.Contains(string(res.Transcript), "sealed "+p) {
		t.Fatalf("changed edit: exit %d\n%s", res.ExitCode, res.Transcript)
	}
	if string(r.ReadFile(p)) == file || string(r.ReadFile(p+".seal")) == sealBytes {
		t.Error("the file or its seal is unchanged")
	}
	if !strings.Contains(string(r.ReadFile(p+".seal")), "names: SMTP_PASSWORD,SMTP_USER\n") {
		t.Errorf("the new seal does not name both variables:\n%s", r.ReadFile(p+".seal"))
	}
	r.checkSealByHand(t, p)
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Errorf("verify:\n%s", v.Stdout)
	}
}

// TestEdit_US5_7_NewFile: scenario 7: a path that does not exist is created with .sops.yaml's
// recipients for it, and sealed.
func TestEdit_US5_7_NewFile(t *testing.T) {
	r := newSealRepo(t)
	p := "hosts/app-host-02/hand/vendor.env.sops"
	res := r.editPTY(t, []byte("VENDOR_API_TOKEN="+testkit.Canary("vendor")+"\n"), false, p)
	if res.ExitCode != 0 {
		t.Fatalf("exit %d\n%s", res.ExitCode, res.Transcript)
	}
	if !strings.Contains(string(r.ReadFile(p)), r.b) || !r.exists(p+".seal") {
		t.Errorf("not created for app-host-02's recipients and sealed:\n%s", r.ReadFile(p))
	}
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Errorf("verify:\n%s", v.Stdout)
	}
}

// TestEdit_US5_8_Refusals: scenario 8 and the failure paths: a minted file points to mint
// --replace; a failed sops edit leaves file and seal alone; no terminal is refused.
func TestEdit_US5_8_Refusals(t *testing.T) {
	r := newSealRepo(t)
	minted := "hosts/app-host-01/secrets/myapp/MYAPP_DB_KEY.env.sops"
	testkit.Encrypt(t, r.Repo, minted, "MYAPP_DB_KEY", testkit.Canary("db"))
	testkit.Mint(t, r.Repo, minted, r.mintKey, testkit.Fields{})
	res := r.editPTY(t, []byte("MYAPP_DB_KEY="+testkit.Canary("typed")+"\n"), true, minted)
	if res.ExitCode != 1 || !strings.Contains(string(res.Transcript), "mintmark mint --replace") {
		t.Errorf("minted: exit %d\n%s", res.ExitCode, res.Transcript)
	}

	p := sealHost + "mail.env.sops"
	r.handDotenv(t, p, "SMTP_PASSWORD")
	testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	file, sealBytes := string(r.ReadFile(p)), string(r.ReadFile(p+".seal"))
	res = r.editPTY(t, []byte("SMTP_PASSWORD="+testkit.Canary("x")+"\n"), false, p) // sops cannot decrypt
	if res.ExitCode != 1 || !strings.Contains(string(res.Transcript), "left as they were") {
		t.Errorf("failed sops edit: exit %d\n%s", res.ExitCode, res.Transcript)
	}
	if string(r.ReadFile(p)) != file || string(r.ReadFile(p+".seal")) != sealBytes {
		t.Error("a failed sops edit changed the file or its seal")
	}

	got := mm(t, "edit", "--repo", r.Dir, "--key", r.opKey.Private, r.Path(p))
	if got.code != 2 || !strings.Contains(got.stderr, "needs a terminal") {
		t.Errorf("no terminal: exit %d\n%s", got.code, got.stderr)
	}
}

// TestEdit_US5_9_DryRun: scenario 9 for edit: --dry-run needs no terminal, shows whether it would
// edit or create the file, runs nothing and changes nothing.
func TestEdit_US5_9_DryRun(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "mail.env.sops"
	r.handDotenv(t, p, "SMTP_PASSWORD")
	testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	before := r.snapshot(t, p, p+".seal")
	editor := []string{"EDITOR=/bin/false"}
	for _, c := range []struct{ path, want string }{
		{p, "edit  " + p},
		{"hosts/app-host-02/hand/vendor.env.sops", "create  hosts/app-host-02/hand/vendor.env.sops"},
	} {
		res := testkit.RunEnv(t, r.Dir, editor, "edit", "--dry-run", "--key", r.opKey.Private, c.path)
		if res.Code != 0 || !strings.Contains(string(res.Stdout), c.want) || !strings.Contains(string(res.Stdout), "Dry run: nothing was changed.") {
			t.Errorf("%s: exit %d:\n%s%s", c.path, res.Code, res.Stdout, res.Stderr)
		}
	}
	if after := r.snapshot(t, p, p+".seal"); !maps.Equal(after, before) {
		t.Error("a dry run changed the file or its seal")
	}
	if r.exists("hosts/app-host-02/hand/vendor.env.sops") {
		t.Error("a dry run created the file")
	}
}

// TestEdit_FinalReview_J1_ComposeUnsafe: a hand-written value Docker Compose would change ($$,
// a $ beside a single quote, a leading quote, a space at either end, a space before #, a line break) is refused when edit
// saves it: the file is left written by sops but not sealed, the message names the variable and
// the reason, never the value; a safe value then seals.
func TestEdit_FinalReview_J1_ComposeUnsafe(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "mail.env.sops"
	r.handDotenv(t, p, "SMTP_PASSWORD")
	testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	sealBytes := string(r.ReadFile(p + ".seal"))
	for _, c := range []struct{ value, why string }{
		{testkit.Canary("dollars") + "$$word", "has $$"},
		{testkit.Canary("dollar") + "$it's", "both a $ and a single quote"},
		{"'" + testkit.Canary("quoted") + "'", "starts with a quote"},
		{testkit.Canary("trail") + " ", "ends with a space"},
		{testkit.Canary("hash") + " #x", "space or tab before #"},
	} {
		res := r.editPTY(t, []byte("SMTP_PASSWORD="+c.value+"\n"), true, p)
		out := string(res.Transcript)
		if res.ExitCode != 1 || !strings.Contains(out, "not sealed") || !strings.Contains(out, "SMTP_PASSWORD") || !strings.Contains(out, c.why) {
			t.Errorf("value that %s: exit %d, want 1 naming SMTP_PASSWORD and why\n%s", c.why, res.ExitCode, out)
		}
		if string(r.ReadFile(p+".seal")) != sealBytes {
			t.Errorf("value that %s: the seal changed", c.why)
		}
	}
	res := r.editPTY(t, []byte("SMTP_PASSWORD="+testkit.Canary("safe")+"\n"), true, p)
	if res.ExitCode != 0 || !strings.Contains(string(res.Transcript), "sealed "+p) {
		t.Fatalf("safe value: exit %d\n%s", res.ExitCode, res.Transcript)
	}
	// A password hash: its $ is safe, since render writes it in single quotes.
	res = r.editPTY(t, []byte("SMTP_PASSWORD=$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$"+testkit.Canary("hash")+"\n"), true, p)
	if res.ExitCode != 0 || !strings.Contains(string(res.Transcript), "sealed "+p) {
		t.Fatalf("password hash: exit %d\n%s", res.ExitCode, res.Transcript)
	}
}

// TestEdit_FR005_ChecksTheSealFirst: when the seal could not be written afterwards, edit stops before
// the editor opens, with the file as it was (#62): otherwise sops has saved a file that fails verify.
func TestEdit_FR005_ChecksTheSealFirst(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "mail.env.sops"
	r.handDotenv(t, p, "SMTP_PASSWORD")
	testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	if err := os.Rename(r.Path(p+".seal"), r.Path("elsewhere")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(r.Path("elsewhere"), r.Path(p+".seal")); err != nil { // never replaced
		t.Fatal(err)
	}
	file := string(r.ReadFile(p))
	res := r.editPTY(t, []byte("SMTP_PASSWORD="+testkit.Canary("new")+"\n"), true, p)
	if res.ExitCode != 2 || !strings.Contains(string(res.Transcript), "The editor was not opened and nothing was changed") {
		t.Errorf("exit %d, want 2 and a refusal before the editor\n%s", res.ExitCode, res.Transcript)
	}
	if string(r.ReadFile(p)) != file {
		t.Error("the file was edited though its seal could not be written")
	}
}

// TestEdit_FR008_KeepsModes: edit and seal keep the seal's mode, and the index's, so a checkout shared through a
// group stays writable by it (#62).
func TestEdit_FR008_KeepsModes(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "mail.env.sops"
	r.handDotenv(t, p, "SMTP_PASSWORD")
	testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	ix := "hosts/app-host-01/mintmark.index"
	if res := mm(t, "index", "--repo", r.Dir, r.Path("hosts/app-host-01")); res.code != 0 {
		t.Fatalf("index: exit %d\n%s", res.code, res.stderr)
	}
	shared := []string{p + ".seal", ix}
	for _, f := range shared {
		if err := os.Chmod(r.Path(f), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	before := string(r.ReadFile(p+".seal")) + string(r.ReadFile(ix))
	check := func(step string) {
		t.Helper()
		now := string(r.ReadFile(p+".seal")) + string(r.ReadFile(ix))
		if now == before {
			t.Errorf("%s: nothing was rewritten: this test proves nothing", step)
		}
		before = now
		for _, f := range shared {
			fi, err := os.Stat(r.Path(f))
			if err != nil || fi.Mode().Perm() != 0o664 {
				t.Errorf("%s: %s has mode %v (%v), want 0664", step, f, fi.Mode().Perm(), err)
			}
		}
	}
	if res := r.editPTY(t, []byte("SMTP_PASSWORD="+testkit.Canary("new")+"\n"), true, p); res.ExitCode != 0 {
		t.Fatalf("edit: exit %d\n%s", res.ExitCode, res.Transcript)
	}
	check("edit")
	r.handDotenv(t, p, "SMTP_PASSWORD")
	wantCode(t, r.seal(t, r.Path(p)), exitOK, "seal")
	check("seal")
}
