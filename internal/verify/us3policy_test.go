package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// policyFor is a policy for the fixture's host, its operator recipient the first of the host's,
// with extra appended to the hosts.
func (f *sealFixture) policyFor(extra string) string {
	return `output:
  path_template: "hosts/{host}/secrets/{service}/{name}.env.sops"
sops_config_file: /repo/.sops.yaml
operator_recipients:
  - ` + f.rcpts[0] + `
hosts:
  app-host-01:
    recipients: sops_config
` + extra
}

// writePolicy writes the policy and signs it as alice.
func (f *sealFixture) writePolicy(text string) {
	f.t.Helper()
	f.r.WritePolicy(text)
	testkit.SignFile(f.t, f.r, ".mintmark/policy.yaml", f.op.Signer(), testkit.NSPolicy)
}

// TestVerify_US3_5a_SignedPolicyChange: scenario 5a. A policy change adding a host, signed by a
// base operator key (with .sops.yaml's rule for it, signed too), passes; unsigned, signed by a
// key the change adds, or failing policy check, it fails naming the policy.
func TestVerify_US3_5a_SignedPolicyChange(t *testing.T) {
	f := newSealFixture(t)
	f.writePolicy(f.policyFor(""))
	f.mint("DB_PASSWORD", testkit.Fields{})
	f.r.Commit("base")
	f.r.Branch("change")

	_, lab := testkit.NewAgeKey(t, true)
	f.writeSops(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.rcpts},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{f.rcpts[0], lab}})
	added := f.policyFor("  lab-host:\n    recipients:\n      - " + f.rcpts[0] + "\n      - " + lab + "\n")
	f.writePolicy(added)
	res := f.verify("--base", "main")
	expectOKBase(t, res)
	if !strings.Contains(string(res.Stdout), "policy signed by alice") {
		t.Errorf("policy signer not named:\n%s", res.Stdout)
	}

	f.r.WritePolicy(added + "# unsigned edit\n")
	wantFail(t, f.verify("--base", "main"), CheckTrustFiles, ".mintmark/policy.yaml", "needs operator review")

	stranger := testkit.NewOperatorKey(t)
	f.r.WritePolicy(added)
	testkit.SignFile(t, f.r, ".mintmark/policy.yaml", stranger.Signer(), testkit.NSPolicy)
	wantFail(t, f.verify("--base", "main"), CheckTrustFiles, ".mintmark/policy.yaml")

	same := f.policyFor("  lab-host:\n    recipients:\n      - " + f.rcpts[0] + "\n      - " + f.rcpts[1] + "\n")
	f.writePolicy(same)
	wantFail(t, f.verify("--base", "main"), CheckOperatorSignatures, ".mintmark/policy.yaml", "check 6", "app-host-01", "lab-host")
}

// TestVerify_US3_PolicyAlwaysChecked: a policy present but unchanged is still checked: edited
// after signing it fails; its warnings are printed and do not fail.
func TestVerify_US3_PolicyAlwaysChecked(t *testing.T) {
	f := newSealFixture(t)
	f.writePolicy(f.policyFor("") + "operator_recipient_check: warn\n")
	f.mint("DB_PASSWORD", testkit.Fields{})
	f.writeSops(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.rcpts},
		testkit.Rule{PathRegex: `^unused/`, Age: f.rcpts})
	res := f.verify()
	wantPass(t, res)
	if !strings.Contains(string(res.Stdout), "warning: check 8") || !strings.Contains(string(res.Stdout), "^unused/") {
		t.Errorf("policy warning not printed:\n%s", res.Stdout)
	}

	f.r.WriteFile(".mintmark/policy.yaml", append(f.r.ReadFile(".mintmark/policy.yaml"), "# edited\n"...))
	wantFail(t, f.verify(), CheckOperatorSignatures, ".mintmark/policy.yaml", "mintmark sign")
}

// TestVerify_FR006_PolicyFlag: --policy names a policy kept outside the repository, checked with
// its own .sig; MINTMARK_POLICY is never read by verify.
func TestVerify_FR006_PolicyFlag(t *testing.T) {
	f := newSealFixture(t)
	f.mint("DB_PASSWORD", testkit.Fields{})
	f.writePolicy(f.policyFor(""))
	dir := t.TempDir()
	outside := filepath.Join(dir, "policy.yaml")
	for _, name := range []string{"policy.yaml", "policy.yaml.sig"} {
		if err := os.WriteFile(filepath.Join(dir, name), f.r.ReadFile(".mintmark/"+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f.remove(".mintmark/policy.yaml")
	f.remove(".mintmark/policy.yaml.sig")

	t.Setenv("MINTMARK_POLICY", filepath.Join(dir, "missing.yaml"))
	res := f.verify()
	wantPass(t, res)
	if strings.Contains(string(res.Stdout), "policy signed") {
		t.Errorf("verify read MINTMARK_POLICY or found a policy:\n%s", res.Stdout)
	}

	res = f.verify("--policy", outside)
	wantPass(t, res)
	if !strings.Contains(string(res.Stdout), "policy signed by alice") {
		t.Errorf("--policy not checked:\n%s", res.Stdout)
	}
	if err := os.WriteFile(outside, append(f.r.ReadFile(".sops.yaml"), '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	wantFail(t, f.verify("--policy", outside), CheckOperatorSignatures, outside)

	if res := f.verify("--policy", filepath.Join(dir, "nope.yaml")); res.Code != 2 {
		t.Errorf("missing --policy: exit %d, want 2", res.Code)
	}
}
