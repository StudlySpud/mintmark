package operator

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

func testIO(stdin string, terminal bool) (*IO, *bytes.Buffer, *bytes.Buffer) {
	var out, errb bytes.Buffer
	return &IO{
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb,
		IsTerminal: func() bool { return terminal },
		Getenv:     func(string) string { return "" },
	}, &out, &errb
}

// TestPolicyPath_F38: --policy wins, then MINTMARK_POLICY, then .mintmark/policy.yaml in the
// repository; the path used is printed first.
func TestPolicyPath_F38(t *testing.T) {
	r := testkit.NewRepo(t)
	io, out, _ := testIO("", false)
	env := map[string]string{}
	io.Getenv = func(k string) string { return env[k] }

	p := PolicyPath(io, r.Dir, "")
	if p != filepath.Join(r.Dir, ".mintmark", "policy.yaml") || !strings.Contains(out.String(), "policy: "+p+" (the repository's)") {
		t.Errorf("default: %q, printed %q", p, out.String())
	}
	out.Reset()
	env[PolicyEnv] = "/etc/elsewhere/policy.yaml"
	if p := PolicyPath(io, r.Dir, ""); p != "/etc/elsewhere/policy.yaml" || !strings.Contains(out.String(), "(from "+PolicyEnv+")") {
		t.Errorf("environment: %q, printed %q", p, out.String())
	}
	out.Reset()
	if p := PolicyPath(io, r.Dir, "/flag/policy.yaml"); p != "/flag/policy.yaml" || !strings.Contains(out.String(), "(from --policy)") {
		t.Errorf("flag: %q, printed %q", p, out.String())
	}
}

// TestRepo: --repo must be the top of a Git checkout.
func TestRepo(t *testing.T) {
	r := testkit.NewRepo(t)
	if got, err := Repo(r.Dir); err != nil || got != r.Dir {
		t.Errorf("Repo(top) = %q, %v", got, err)
	}
	sub := filepath.Join(r.Dir, "hosts")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Repo(sub); !isCannotRun(err) || !strings.Contains(err.Error(), "top") {
		t.Errorf("Repo(sub) = %v", err)
	}
	if _, err := Repo(t.TempDir()); !isCannotRun(err) {
		t.Errorf("Repo(not git) = %v", err)
	}
}

func isCannotRun(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == ExitCannotRun
}

func plan() *Plan {
	p := &Plan{}
	p.Add("sign", ".sops.yaml", "")
	p.Add("updatekeys", "hosts/lab-host/.env.sops", "+age1pq1new -age1pq1old")
	return p
}

// TestConfirm_R15: --dry-run shows the plan and proceeds with nothing; --yes proceeds without
// asking; with a terminal, "y" or "yes" proceeds and anything else declines (exit 1); without a
// terminal and without --yes it refuses (exit 2) before anything changes; an empty plan has
// nothing to do (exit 0).
func TestConfirm_R15(t *testing.T) {
	cases := []struct {
		name     string
		stdin    string
		terminal bool
		opts     ConfirmOptions
		proceed  bool
		code     int
	}{
		{"dry run", "y\n", true, ConfirmOptions{DryRun: true}, false, ExitOK},
		{"yes flag, no terminal", "", false, ConfirmOptions{Yes: true}, true, ExitOK},
		{"answer y", "y\n", true, ConfirmOptions{}, true, ExitOK},
		{"answer yes", "yes\n", true, ConfirmOptions{}, true, ExitOK},
		{"answer Y", "Y\n", true, ConfirmOptions{}, true, ExitOK},
		{"answer n", "n\n", true, ConfirmOptions{}, false, ExitFailed},
		{"answer empty", "\n", true, ConfirmOptions{}, false, ExitFailed},
		{"answer yess", "yess\n", true, ConfirmOptions{}, false, ExitFailed},
		{"end of input", "", true, ConfirmOptions{}, false, ExitFailed},
		{"no terminal", "y\n", false, ConfirmOptions{}, false, ExitCannotRun},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			io, out, _ := testIO(c.stdin, c.terminal)
			proceed, code := Confirm(io, plan(), c.opts)
			if proceed != c.proceed || code != c.code {
				t.Errorf("Confirm = %v, %d; want %v, %d", proceed, code, c.proceed, c.code)
			}
			if !strings.Contains(out.String(), "updatekeys  hosts/lab-host/.env.sops") {
				t.Errorf("plan not shown:\n%s", out.String())
			}
		})
	}
	io, out, _ := testIO("y\n", true)
	if proceed, code := Confirm(io, &Plan{}, ConfirmOptions{}); proceed || code != ExitOK || !strings.Contains(out.String(), "Nothing to do") {
		t.Errorf("empty plan: %v, %d, %q", proceed, code, out.String())
	}
}

// TestError_ExitCodes: Error carries its exit status (research R16).
func TestError_ExitCodes(t *testing.T) {
	if e := CannotRun("x %d", 1); e.Code != ExitCannotRun || e.Error() != "x 1" {
		t.Errorf("CannotRun = %+v", e)
	}
	if e := Failed("y"); e.Code != ExitFailed {
		t.Errorf("Failed = %+v", e)
	}
	if ExitCode(nil) != ExitOK || ExitCode(Failed("y")) != ExitFailed || ExitCode(errors.New("z")) != ExitCannotRun {
		t.Error("ExitCode")
	}
}

// TestStdIO_DevNullIsNotATerminal: standard input from /dev/null, a character device, is not a
// terminal a person can answer on, so a command must not prompt there.
func TestStdIO_DevNullIsNotATerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old }()
	if StdIO().IsTerminal() {
		t.Error("/dev/null was taken for a terminal")
	}
}

// TestClosingVerify_SaysWhatHappened: after a command changed files, a verify that fails and
// one that could not run each fail the command, saying which, so nobody commits unchecked files.
func TestClosingVerify_SaysWhatHappened(t *testing.T) {
	r := testkit.NewRepo(t)
	_, rc := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/`, Age: []string{rc}})

	io, _, errb := testIO("", false)
	if code := ClosingVerify(io, r.Dir, true); code != ExitFailed || !strings.Contains(errb.String(), "could not run") {
		t.Errorf("no allowed_signers: exit %d, stderr %q", code, errb.String())
	}
	io, _, errb = testIO("", false)
	if code := ClosingVerify(io, r.Dir, false); code != ExitCannotRun || errb.String() == "" {
		t.Errorf("nothing changed: exit %d, want verify's own 2", code)
	}

	_, pub := testkit.NewSigningKey(t)
	r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", pub))
	testkit.EncryptLines(t, r, "hosts/a/x.env.sops", "X_TOKEN="+testkit.Canary("x"))
	io, _, errb = testIO("", false)
	if code := ClosingVerify(io, r.Dir, true); code != ExitFailed || !strings.Contains(errb.String(), "verify now fails") {
		t.Errorf("unsealed file: exit %d, stderr %q", code, errb.String())
	}
}
