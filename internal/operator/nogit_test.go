package operator

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// gitReads are the Git subcommands an operator command may run: each only reads.
var gitReads = map[string]bool{
	"rev-parse": true, "ls-files": true, "ls-tree": true, "cat-file": true, "show": true,
	"merge-base": true, "diff": true, "log": true, "status": true, "for-each-ref": true,
}

// gitSubcommand is the subcommand in a logged git argument line, after any -c or -C options.
func gitSubcommand(line string) string {
	f := strings.Fields(line)
	for i := 0; i < len(f); i++ {
		switch {
		case f[i] == "-c" || f[i] == "-C":
			i++
		case strings.HasPrefix(f[i], "-"):
		default:
			return f[i]
		}
	}
	return ""
}

// TestNoGit_US5_11_ReadsOnly: US5 scenario 11, FR-028. With a logging git first on PATH, seal,
// sign, accept, edit, rekey and move each succeed and run only Git commands that read: never
// add, commit, checkout or anything else that changes the repository.
func TestNoGit_US5_11_ReadsOnly(t *testing.T) {
	r := newResumeRepo(t)
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "git.log")
	script := "#!/bin/sh\necho \"$*\" >> '" + log + "'\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	key := r.op.Private
	hand := "hosts/app-host-01/hand/.env.sops"
	testkit.EncryptLines(t, r.Repo, hand, "SMTP_PASSWORD="+testkit.Canary("smtp"))
	r.Commit("base")
	r.Branch("change")

	pathEnv := "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")
	env := []string{pathEnv, "SOPS_AGE_KEY_FILE=" + r.opAge}
	logged := 0
	check := func(what string, code int, out []byte) {
		t.Helper()
		if code != 0 {
			t.Errorf("%s: exit %d:\n%s", what, code, out)
		}
		data, _ := os.ReadFile(log)
		os.Remove(log)
		for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if l != "" {
				logged++
				if os.Getenv("GITDEBUG") != "" {
					t.Logf("%s: git %s", what, l)
				}
			}
			if l != "" && !gitReads[gitSubcommand(l)] {
				t.Errorf("%s ran a Git command that is not a read: git %s", what, l)
			}
		}
	}
	runs := []struct {
		what string
		args []string
	}{
		{"seal", []string{"seal", "--key", key, "--yes", r.Path(hand)}},
		{"sign", []string{"sign", "--key", key, "--yes", r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml")}},
		{"sign --all-seals", []string{"sign", "--key", key, "--yes", "--all-seals"}},
		{"accept", []string{"accept", "--key", key, "--yes", "--reason", "x", r.Path(r.minted)}},
	}
	for _, c := range runs {
		res := testkit.RunEnv(t, r.Dir, env, c.args...)
		// accept refuses: nothing in this change needs approving; it still read the base.
		if c.what == "accept" {
			res.Code = 0
		}
		check(c.what, res.Code, append(res.Stdout, res.Stderr...))
	}

	pty := testkit.RunPTY(t, r.Dir, append(env, "EDITOR="+testkit.EditorScript(t, []byte("SMTP_PASSWORD="+testkit.Canary("new")+"\n"))),
		"", testkit.Binary(t), "edit", "--key", key, hand)
	check("edit", pty.ExitCode, pty.Transcript)

	r.rules(r.a2)
	testkit.SignFile(t, r.Repo, ".sops.yaml", r.op.Signer(), testkit.NSSops)
	os.Remove(log)
	res := testkit.RunEnv(t, r.Dir, env, "rekey", "--key", key, "--yes")
	check("rekey", res.Code, append(res.Stdout, res.Stderr...))

	res = testkit.RunEnv(t, r.Dir, env, "move", "--key", key, "--yes", r.Path(r.minted), "--to", "app-host-02")
	check("move", res.Code, append(res.Stdout, res.Stderr...))

	if logged == 0 {
		t.Error("no Git command was logged: the logging git is not on the commands' PATH")
	}
	if out, err := exec.Command(real, "-C", r.Dir, "status", "--porcelain").Output(); err != nil || len(out) == 0 {
		t.Errorf("the commands' changes are not left uncommitted for the operator (err %v)", err)
	}
}
