package operator

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// resumeRepo is a repository with a signed policy and .sops.yaml for two hosts, a minted file and
// a sealed YAML file on app-host-01, an operator key named alice, and sops able to find the
// operator's age key. It returns the repo, the key and the recipients.
type resumeRepo struct {
	*testkit.Repo
	op           testkit.OperatorKey
	opAge, opR   string
	a, b, a2     string
	minted, yaml string
	mintKey      string // the minter's throwaway signing key, for tests that mint
}

func newResumeRepo(t *testing.T) *resumeRepo {
	t.Helper()
	r := &resumeRepo{Repo: testkit.NewRepo(t), op: testkit.NewOperatorKey(t)}
	r.opAge, r.opR = testkit.NewAgeKey(t, true)
	_, r.a = testkit.NewAgeKey(t, true)
	_, r.b = testkit.NewAgeKey(t, true)
	_, r.a2 = testkit.NewAgeKey(t, true)
	t.Setenv("SOPS_AGE_KEY_FILE", r.opAge)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	var mintPub string
	r.mintKey, mintPub = testkit.NewSigningKey(t)
	r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", mintPub))
	r.WriteOperatorSigners(strings.Replace(testkit.OperatorSigner(r.op.PublicKey), "operator ", "alice ", 1))
	r.rules(r.a)
	r.WritePolicy(`output:
  path_template: "hosts/{host}/secrets/{service}/{name}.env.sops"
sops_config_file: /repo/.sops.yaml
operator_recipients:
  - ` + r.opR + `
hosts:
  app-host-01:
    recipients: sops_config
  app-host-02:
    recipients: sops_config
`)
	r.minted = "hosts/app-host-01/secrets/myapp/MYAPP_DB_KEY.env.sops"
	testkit.Encrypt(t, r.Repo, r.minted, "MYAPP_DB_KEY", testkit.Canary("db"))
	testkit.Mint(t, r.Repo, r.minted, r.mintKey, testkit.Fields{})
	r.yaml = "hosts/app-host-01/secrets/myapp/config.yaml"
	testkit.EncryptAs(t, r.Repo, r.yaml, "yaml", []byte("password: "+testkit.Canary("yaml")+"\n"))
	testkit.Seal(t, r.Repo, r.yaml, r.op.Signer(), testkit.SealFields{SealedBy: "alice"})
	testkit.SignFile(t, r.Repo, ".mintmark/policy.yaml", r.op.Signer(), testkit.NSPolicy)
	testkit.SignFile(t, r.Repo, ".sops.yaml", r.op.Signer(), testkit.NSSops)
	r.mustVerify(t)
	return r
}

// rules writes .sops.yaml with host1 as given and host2 its own.
func (r *resumeRepo) rules(host1 string) {
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{host1, r.opR}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r.b, r.opR}},
	)
}

func (r *resumeRepo) mustVerify(t *testing.T) {
	t.Helper()
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Fatalf("verify:\n%s", v.Stdout)
	}
}

// run runs a command with afterFile failing after the first file when interrupt is set.
func (r *resumeRepo) run(t *testing.T, interrupt bool, cmd func(*IO) int) (int, string) {
	t.Helper()
	return r.runHook(t, func(call int) error {
		if interrupt && call == 1 {
			return errors.New("interrupted for the test")
		}
		return nil
	}, cmd)
}

// runHook runs a command that calls after once each file is done, with the count of files so far.
func (r *resumeRepo) runHook(t *testing.T, after func(call int) error, cmd func(*IO) int) (int, string) {
	t.Helper()
	calls := 0
	afterFile = func(string) error {
		calls++
		return after(calls)
	}
	t.Cleanup(func() { afterFile = nil })
	io, out, errb := testIO("", false)
	io.Getenv = os.Getenv
	code := cmd(io)
	testkit.CheckNoLeak(t, out.Bytes(), errb.Bytes())
	return code, out.String() + errb.String()
}

func (r *resumeRepo) rekey(io *IO) int {
	return Rekey(io, RekeyOptions{Repo: r.Dir, Key: r.op.Private, Confirm: ConfirmOptions{Yes: true}})
}

// pendingEmpty reports whether no pending copy is left.
func pendingEmpty(t *testing.T) bool {
	t.Helper()
	var left []string
	root := os.Getenv("XDG_STATE_HOME") + "/mintmark/pending"
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		sub, _ := os.ReadDir(root + "/" + e.Name())
		for _, s := range sub {
			left = append(left, s.Name())
		}
	}
	return len(left) == 0
}

// TestResume_R10_RekeyInterrupted: scenario 10: rekey interrupted after its first file finishes
// on a second run; verify passes and no pending copy is left.
func TestResume_R10_RekeyInterrupted(t *testing.T) {
	r := newResumeRepo(t)
	r.rules(r.a2)
	code, out := r.run(t, true, r.rekey)
	if code != ExitFailed || !strings.Contains(out, "Run mintmark rekey again") {
		t.Fatalf("interrupted run: exit %d\n%s", code, out)
	}
	// Issue #65: every file that loses the recipient is named, since the second run no longer
	// sees the first file's.
	if !strings.Contains(out, "Recipients were removed.") || !strings.Contains(out, "     "+r.minted+"\n") || !strings.Contains(out, " && mintmark seal "+r.yaml+"\n") {
		t.Errorf("the interrupted run does not say what the removed key can open:\n%s", out)
	}
	code, out = r.run(t, false, r.rekey)
	if code != ExitOK {
		t.Fatalf("second run: exit %d\n%s", code, out)
	}
	r.mustVerify(t)
	if !pendingEmpty(t) {
		t.Error("a pending copy was left")
	}
}

// TestResume_R10_BetweenUpdateKeysAndReseal: a re-key interrupted after sops updatekeys but before
// the re-seal (its pending copy saved) is finished by re-sealing; without the copy, or when the
// file differs from it beyond recipients, the command stops naming the file.
func TestResume_R10_BetweenUpdateKeysAndReseal(t *testing.T) {
	setup := func(t *testing.T) (*resumeRepo, string) {
		r := newResumeRepo(t)
		r.rules(r.a2)
		testkit.SignFile(t, r.Repo, ".sops.yaml", r.op.Signer(), testkit.NSSops)
		testkit.Rekey(t, r.Repo, r.minted, r.opAge)
		root, err := pendingRoot(&IO{Getenv: os.Getenv}, mustAbs(t, r.Dir))
		if err != nil {
			t.Fatal(err)
		}
		return r, root
	}

	t.Run("with its pending copy", func(t *testing.T) {
		r, root := setup(t)
		if err := savePending(root, r.yaml, r.ReadFile(r.yaml)); err != nil {
			t.Fatal(err)
		}
		testkit.Rekey(t, r.Repo, r.yaml, r.opAge)
		code, out := r.run(t, false, r.rekey)
		if code != ExitOK || !strings.Contains(out, "finishing an interrupted re-key") {
			t.Fatalf("exit %d\n%s", code, out)
		}
		r.mustVerify(t)
		if !pendingEmpty(t) {
			t.Error("the pending copy was left")
		}
	})
	t.Run("without a copy", func(t *testing.T) {
		r, _ := setup(t)
		testkit.Rekey(t, r.Repo, r.yaml, r.opAge)
		code, out := r.run(t, false, r.rekey)
		if code != ExitFailed || !strings.Contains(out, "refused: "+r.yaml) || !strings.Contains(out, "mintmark seal "+r.yaml) {
			t.Errorf("exit %d\n%s", code, out)
		}
	})
	t.Run("differs beyond recipients", func(t *testing.T) {
		r, root := setup(t)
		if err := savePending(root, r.yaml, r.ReadFile(r.yaml)); err != nil {
			t.Fatal(err)
		}
		testkit.EncryptAs(t, r.Repo, r.yaml, "yaml", []byte("password: "+testkit.Canary("other")+"\n"))
		code, out := r.run(t, false, r.rekey)
		if code != ExitFailed || !strings.Contains(out, "refused: "+r.yaml) {
			t.Errorf("exit %d\n%s", code, out)
		}
	})
}

// TestResume_R10_MoveInterrupted: move interrupted after its first file finishes on a second run.
func TestResume_R10_MoveInterrupted(t *testing.T) {
	r := newResumeRepo(t)
	move := func(io *IO) int {
		return Move(io, MoveOptions{Repo: r.Dir, Key: r.op.Private, Confirm: ConfirmOptions{Yes: true},
			Source: r.Path("hosts/app-host-01/secrets/myapp"), To: "app-host-02"})
	}
	code, out := r.run(t, true, move)
	if code != ExitFailed || !strings.Contains(out, "Run mintmark move again") {
		t.Fatalf("interrupted run: exit %d\n%s", code, out)
	}
	code, out = r.run(t, false, move)
	if code != ExitOK {
		t.Fatalf("second run: exit %d\n%s", code, out)
	}
	r.mustVerify(t)
	for _, p := range []string{r.minted, r.yaml} {
		if _, err := os.Stat(r.Path(p)); err == nil {
			t.Errorf("%s is still there", p)
		}
		if _, err := os.Stat(r.Path(strings.Replace(p, "app-host-01", "app-host-02", 1))); err != nil {
			t.Errorf("%s was not moved", p)
		}
	}
	if !pendingEmpty(t) {
		t.Error("a pending copy was left")
	}
}

// TestResume_R10_MoveFindsPartialCopy: a move interrupted after copying, before re-keying, is
// recognised and finished; a different file at the destination is refused.
func TestResume_R10_MoveFindsPartialCopy(t *testing.T) {
	r := newResumeRepo(t)
	dst := strings.Replace(r.yaml, "app-host-01", "app-host-02", 1)
	r.WriteFile(dst, r.ReadFile(r.yaml))
	r.WriteFile(dst+".seal", r.ReadFile(r.yaml+".seal"))
	move := func(io *IO) int {
		return Move(io, MoveOptions{Repo: r.Dir, Key: r.op.Private, Confirm: ConfirmOptions{Yes: true},
			Source: r.Path(r.yaml), To: "app-host-02"})
	}
	code, out := r.run(t, false, move)
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	r.mustVerify(t)

	other := strings.Replace(r.minted, "app-host-01", "app-host-02", 1)
	r.WriteFile(other, []byte("not the same file\n"))
	code, out = r.run(t, false, func(io *IO) int {
		return Move(io, MoveOptions{Repo: r.Dir, Key: r.op.Private, Confirm: ConfirmOptions{Yes: true},
			Source: r.Path(r.minted), To: "app-host-02"})
	})
	if code != ExitFailed || !strings.Contains(out, "already exists and is a different file") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func mustAbs(t *testing.T, dir string) string {
	t.Helper()
	abs, err := evalAbs(dir)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// moveTo is a move of source to app-host-02.
func (r *resumeRepo) moveTo(source string) func(*IO) int {
	return func(io *IO) int {
		return Move(io, MoveOptions{Repo: r.Dir, Key: r.op.Private, Confirm: ConfirmOptions{Yes: true}, Source: r.Path(source), To: "app-host-02"})
	}
}

// indexed runs mintmark index for folders, or for every index there is when none is given.
func (r *resumeRepo) indexed(t *testing.T, folders ...string) {
	t.Helper()
	var abs []string
	for _, f := range folders {
		abs = append(abs, r.Path(f))
	}
	if code, out := r.run(t, false, func(io *IO) int { return Index(io, IndexOptions{Repo: r.Dir, Folders: abs}) }); code != ExitOK {
		t.Fatalf("index: exit %d\n%s", code, out)
	}
}

// TestMove_FR005_Claims: a path is one item's only, its companions' paths included.
func TestMove_FR005_Claims(t *testing.T) {
	item := func(src, dst string) *moveItem { return &moveItem{src: &managed{rel: src}, dstRel: dst} }
	for name, c := range map[string]struct {
		items []*moveItem
		want  int
	}{
		"apart":                  {[]*moveItem{item("a/x", "c/x"), item("b/y", "c/y")}, 0},
		"same path":              {[]*moveItem{item("a/x", "c/x"), item("b/x", "c/x")}, 1},
		"three on one path":      {[]*moveItem{item("a/x", "c/x"), item("b/x", "c/x"), item("d/x", "c/x")}, 2},
		"another's seal":         {[]*moveItem{item("a/x", "c/x"), item("b/x.seal", "c/x.seal")}, 1},
		"another's seal, before": {[]*moveItem{item("b/x.seal", "c/x.seal"), item("a/x", "c/x")}, 1},
	} {
		var got []string
		checkMoveDestinations(c.items, func(rel, format string, a ...any) { got = append(got, rel) })
		if len(got) != c.want {
			t.Errorf("%s: refused %v, want %d", name, got, c.want)
		}
	}
}

// TestMove_FR005_DestinationTaken: a file that appears at a destination after the plan was made is
// never overwritten: the move stops, naming it and the files already moved.
func TestMove_FR005_DestinationTaken(t *testing.T) {
	r := newResumeRepo(t)
	dst := strings.Replace(r.yaml, "app-host-01", "app-host-02", 1)
	src, seal := string(r.ReadFile(r.yaml)), string(r.ReadFile(r.yaml+".seal"))
	code, out := r.runHook(t, func(call int) error {
		if call == 1 {
			r.WriteFile(dst, []byte("somebody else's\n"))
			r.WriteFile(dst+".seal", []byte("their seal\n"))
		}
		return nil
	}, r.moveTo("hosts/app-host-01"))
	if code != ExitFailed || !strings.Contains(out, "Already moved: "+r.minted) || !strings.Contains(out, "Move or remove "+dst) {
		t.Errorf("exit %d\n%s", code, out)
	}
	for p, want := range map[string]string{dst: "somebody else's\n", dst + ".seal": "their seal\n", r.yaml: src, r.yaml + ".seal": seal} {
		if string(r.ReadFile(p)) != want {
			t.Errorf("%s changed", p)
		}
	}
	os.Remove(r.Path(dst))
	os.Remove(r.Path(dst + ".seal"))
	if code, out := r.run(t, false, r.moveTo("hosts/app-host-01")); code != ExitOK {
		t.Errorf("after clearing it: exit %d\n%s", code, out)
	}
}

// TestResume_FR006_NoSourceLeft: a move interrupted once its last source is gone names the commands
// that finish it, and they do; run again, it says what may have happened.
func TestResume_FR006_NoSourceLeft(t *testing.T) {
	single := func(t *testing.T) *resumeRepo {
		r := newResumeRepo(t)
		os.Remove(r.Path(r.yaml))
		os.Remove(r.Path(r.yaml + ".seal"))
		return r
	}
	t.Run("with an index", func(t *testing.T) {
		r := single(t)
		r.indexed(t, "hosts/app-host-01/secrets")
		code, out := r.run(t, true, r.moveTo(r.minted))
		if code != ExitFailed || strings.Contains(out, "mintmark move again") ||
			!strings.Contains(out, "mintmark index hosts/app-host-01/secrets hosts/app-host-02/secrets, then mintmark verify") {
			t.Fatalf("interrupted: exit %d\n%s", code, out)
		}
		for _, source := range []string{r.minted, "hosts/app-host-01"} {
			code, out = r.run(t, false, r.moveTo(source))
			if code != ExitCannotRun || !strings.Contains(out, "may already have moved it: run mintmark index, then mintmark verify") {
				t.Errorf("again from %s: exit %d\n%s", source, code, out)
			}
		}
		if v := testkit.Verify(t, r.Dir); v.Code == 0 {
			t.Error("verify passes before the index is rewritten: this test shows nothing")
		}
		r.indexed(t, "hosts/app-host-01/secrets", "hosts/app-host-02/secrets")
		r.mustVerify(t)
		if !strings.Contains(string(r.ReadFile("hosts/app-host-02/secrets/mintmark.index")), "myapp/MYAPP_DB_KEY.env.sops ") {
			t.Error("the destination's index does not list the file")
		}
	})
	t.Run("without an index", func(t *testing.T) {
		r := single(t)
		code, out := r.run(t, true, r.moveTo(r.minted))
		if code != ExitFailed || strings.Contains(out, "mintmark index") || !strings.Contains(out, "mintmark verify") || strings.Contains(out, "mintmark move again") {
			t.Fatalf("interrupted: exit %d\n%s", code, out)
		}
		code, out = r.run(t, false, r.moveTo(r.minted))
		if code != ExitCannotRun || strings.Contains(out, "mintmark index") || !strings.Contains(out, "may already have moved it: run mintmark verify") {
			t.Errorf("again: exit %d\n%s", code, out)
		}
		r.mustVerify(t)
	})
	t.Run("sources left", func(t *testing.T) {
		r := newResumeRepo(t)
		if code, out := r.run(t, true, r.moveTo("hosts/app-host-01")); code != ExitFailed || !strings.Contains(out, "Run mintmark move again") {
			t.Errorf("exit %d\n%s", code, out)
		}
	})
}

// TestMove_FR005_WriteFresh: a secret file is only ever created at its destination, even if another
// file appears there at the last moment.
func TestMove_FR005_WriteFresh(t *testing.T) {
	dir := t.TempDir()
	dst := dir + "/there"
	os.WriteFile(dst, []byte("theirs"), 0o600)
	if err := writeLike(dir+"/src", dst, []byte("ours"), true); !errors.Is(err, os.ErrExist) {
		t.Errorf("writeLike: %v", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "theirs" {
		t.Error("the file was overwritten")
	}
}
