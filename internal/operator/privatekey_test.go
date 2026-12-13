//go:build linux

package operator

import (
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestPrivateKey_R13_NeverOpened: SC-004. With the operator key in ssh-agent and --key naming its
// .pub file, seal, sign, edit, rekey, accept and move each run to success while inotify watches
// the private key file: no process opens it, so neither Mintmark nor anything it starts reads it.
func TestPrivateKey_R13_NeverOpened(t *testing.T) {
	r := newResumeRepo(t)
	env := append([]string{"SOPS_AGE_KEY_FILE=" + r.opAge}, testkit.NewAgent(t, r.op)...)
	opens := testkit.WatchOpens(t, r.op.Private)
	pub := r.op.Public

	noOpens := func(what string) {
		t.Helper()
		if n := opens(); n != 0 {
			t.Fatalf("%s opened the private key %d times", what, n)
		}
	}
	run := func(what string, args ...string) {
		t.Helper()
		res := testkit.RunEnv(t, r.Dir, env, args...)
		if res.Code != 0 {
			t.Fatalf("%s: exit %d\n%s%s", what, res.Code, res.Stdout, res.Stderr)
		}
		noOpens(what)
	}

	hand := "hosts/app-host-01/hand/.env.sops"
	testkit.EncryptLines(t, r.Repo, hand, "SMTP_PASSWORD="+testkit.Canary("smtp"))
	run("seal", "seal", "--key", pub, "--yes", r.Path(hand))
	run("sign", "sign", "--key", pub, "--yes", r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml"))

	editor := testkit.EditorScript(t, []byte("SMTP_PASSWORD="+testkit.Canary("smtp2")+"\n"))
	pty := testkit.RunPTY(t, r.Dir, append([]string{"EDITOR=" + editor}, env...), "", testkit.Binary(t), "edit", "--key", pub, hand)
	if pty.ExitCode != 0 {
		t.Fatalf("edit: exit %d\n%s", pty.ExitCode, pty.Transcript)
	}
	noOpens("edit")

	r.rules(r.a2)
	run("rekey", "rekey", "--key", pub, "--yes")

	data := "hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops"
	testkit.Encrypt(t, r.Repo, data, "MYAPP_DATA_KEY", testkit.Canary("data"))
	testkit.Mint(t, r.Repo, data, r.mintKey, testkit.Fields{Rotation: "forbidden"})
	r.Commit("base")
	r.Branch("change")
	testkit.Encrypt(t, r.Repo, data, "MYAPP_DATA_KEY", testkit.Canary("data2"))
	testkit.Mint(t, r.Repo, data, r.mintKey, testkit.Fields{Rotation: "forbidden", MintedAt: "2026-12-08T01:02:03Z"})
	run("accept", "accept", "--key", pub, "--yes", "--reason", "test", r.Path(data))

	run("move", "move", "--key", pub, "--yes", "hosts/app-host-01/secrets/myapp", "--to", "app-host-02")
}
