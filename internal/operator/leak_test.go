package operator

import (
	"os"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestLeak_N2_EveryCommand: FR-034, N2. In a repository whose secret files hold canary values,
// including one written in plaintext where a value should be encrypted, every operator command's
// success and failure paths, in text and (where offered) JSON, print no canary value. The binary
// runs through testkit.RunEnv and testkit.Verify, which fail the test on any canary in standard
// output or standard error.
func TestLeak_N2_EveryCommand(t *testing.T) {
	r := newResumeRepo(t)
	env := []string{"SOPS_AGE_KEY_FILE=" + r.opAge}
	key := r.op.Private

	// A hand-written file with a plaintext value (refused by seal), and one well-formed.
	plain := "hosts/app-host-01/hand/plain.env.sops"
	good := "hosts/app-host-01/hand/.env.sops"
	testkit.EncryptLines(t, r.Repo, good, "SMTP_PASSWORD="+testkit.Canary("smtp"))
	enc := string(r.ReadFile(good))
	r.WriteFile(plain, []byte(strings.Replace(enc, "SMTP_PASSWORD=ENC[", "VENDOR_API_TOKEN="+testkit.Canary("plain")+"\nSMTP_PASSWORD=ENC[", 1)))

	type run struct {
		what string
		args []string
	}
	cases := []run{
		{"policy check", []string{"policy", "check"}},
		{"policy check, bad policy file", []string{"policy", "check", "--policy", r.Path(plain)}},
		{"seal refused: plaintext value", []string{"seal", "--key", key, "--yes", r.Path(plain)}},
		{"seal --all refused", []string{"seal", "--key", key, "--yes", "--all"}},
		{"seal good, dry run", []string{"seal", "--key", key, "--dry-run", r.Path(good)}},
		{"seal good", []string{"seal", "--key", key, "--yes", r.Path(good)}},
		{"sign", []string{"sign", "--key", key, "--yes", r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml")}},
		{"sign a secret file, refused", []string{"sign", "--key", key, "--yes", r.Path(plain)}},
		{"sign --all-seals", []string{"sign", "--key", key, "--yes", "--all-seals"}},
		{"edit without a terminal", []string{"edit", "--key", key, plain}},
		{"rekey, nothing to do", []string{"rekey", "--key", key, "--yes"}},
		{"move to an unknown host", []string{"move", "--key", key, "--yes", r.minted, "--to", "no-such-host"}},
		{"move, dry run", []string{"move", "--key", key, "--dry-run", r.minted, "--to", "app-host-02"}},
		{"trust add-operator, private key", []string{"trust", "add-operator", "--out", r.Path("x"), "--yes", "--", readFile(t, key)}},
		{"operator-key add, private key", []string{"operator-key", "add", "--data-dir", t.TempDir(), "--", readFile(t, key)}},
	}
	for _, c := range cases {
		res := testkit.RunEnv(t, r.Dir, env, c.args...) // fails the test on a leak
		if os.Getenv("LEAKDEBUG") != "" {
			t.Logf("%s: exit %d: %s", c.what, res.Code, firstLine(string(res.Stderr)+string(res.Stdout)))
		}
	}
	if _, err := os.Stat(r.Path("x")); err == nil {
		t.Error("trust add-operator wrote a file from a private key")
	}

	// verify in text and JSON, passing and failing, and --signed-by.
	for _, args := range [][]string{nil, {"--signed-by", r.op.Fingerprint(t)}} {
		testkit.Verify(t, r.Dir, args...)
		testkit.Verify(t, r.Dir, append([]string{"--json"}, args...)...)
	}
	r.Commit("base")
	r.Branch("change")
	testkit.RunEnv(t, r.Dir, env, "accept", "--key", key, "--yes", "--reason", "x", r.Path(r.minted)) // nothing to approve
	testkit.RunPTY(t, r.Dir, env, "", testkit.Binary(t), "edit", "--key", key, r.minted)              // a minted file
	r.rules(r.a2)
	testkit.RunEnv(t, r.Dir, env, "rekey", "--key", key, "--yes") // re-keys, then verify fails on plain
	testkit.Verify(t, r.Dir, "--base", "main")
	testkit.Verify(t, r.Dir, "--base", "main", "--json")
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return l
}
