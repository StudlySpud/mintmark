package verify

import (
	"os"
	"os/exec"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// FR-015, F15: verify makes no network connection. testkit.Verify runs every scenario a second
// time in testkit.OfflineEnv and requires identical output, so every test in this package checks
// it. This test checks that OfflineEnv really cuts the network off for the processes verify runs.
func TestOffline_EnvironmentCutsTheNetwork(t *testing.T) {
	testkit.RequireTools(t)
	cmd := exec.Command("git", "ls-remote", "https://github.com/git/git", "HEAD")
	cmd.Env = append(os.Environ(), testkit.OfflineEnv...)
	cmd.Env = append(cmd.Env, "GIT_TERMINAL_PROMPT=0")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("git reached the network with OfflineEnv set:\n%s", out)
	}
}

// TestOffline_BaseMode: a --base run, which reads Git history, is the same offline. (Every test
// already checks this through testkit.Verify; this one names it.)
func TestOffline_BaseMode(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	f.commitBase()
	f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	expectFail(t, f.verify("--base", "main"), CheckRotation, p)
}

// TestOffline_OperatorScenarios: a run with seals, an approved forbidden change and check 8 on a
// signed .sops.yaml and policy is the same offline (F15; testkit.Verify runs it both ways).
func TestOffline_OperatorScenarios(t *testing.T) {
	f := newSealFixture(t)
	f.writePolicy(f.policyFor(""))
	p := hand + "mail.env.sops"
	f.handDotenv(p)
	f.seal(p, testkit.SealFields{})
	d := f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden"})
	from := testkit.ContentHash(f.r.ReadFile(d))
	f.commitBase()
	f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden", MintedAt: "2026-12-08T01:02:03Z"})
	testkit.Approve(t, f.r, d, f.op.Signer(), testkit.ApprovalFields{MintedFor: "app-host-01", Name: "MYAPP_DATA_KEY",
		FromSHA256: from, ToSHA256: testkit.ContentHash(f.r.ReadFile(d)), AcceptedBy: "alice"})
	expectOKBase(t, f.verify("--base", "main"))
	f.verify("--signed-by", f.op.Fingerprint(t))
}
