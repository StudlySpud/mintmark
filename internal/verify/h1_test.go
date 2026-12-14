package verify

import (
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestVerify_H1_FileHeldToItsHostsRecipients: phase 6 review H1. With an unanchored .sops.yaml
// rule for app-host-02 listed first, a file at one of app-host-01's paths whose service is
// "app-host-02" matches that rule, so sops (and an unfixed minter) encrypt it to app-host-02's
// keys, and check 4's rule comparison alone passes it. Verify refuses it: a file at a host's
// path must have the recipients the signed policy gives that host. A split rule that gives the
// host's paths the same keys passes.
func TestVerify_H1_FileHeldToItsHostsRecipients(t *testing.T) {
	f := newSealFixture(t)
	_, h2 := testkit.NewAgeKey(t, true)
	f.writePolicy(f.policyFor("  app-host-02:\n    recipients: sops_config\n"))
	f.writeSops(
		testkit.Rule{PathRegex: `app-host-02/`, Age: []string{f.rcpts[0], h2}},
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.rcpts})
	steered := "hosts/app-host-01/secrets/app-host-02/APP_HOST_02_X.env.sops"
	testkit.Encrypt(t, f.r, steered, "APP_HOST_02_X", testkit.Canary("steered"))
	f.receipt(steered, testkit.Fields{})
	wantFail(t, f.verify(), CheckRecipients, steered, "host app-host-01", "sample path", "Anchor")
	f.remove(steered)
	f.remove(steered + ".mint")

	// Phase 6 re-review R1: anywhere under the host's directory, not only at template paths.
	for _, p := range []string{
		"hosts/app-host-01/secrets/x/app-host-02/APP_HOST_02_X.env.sops",
		"hosts/app-host-01/app-host-02/APP_HOST_02_X.env.sops",
		"hosts/app-host-01/secrets/app-host-02/.env.sops",
	} {
		testkit.Encrypt(t, f.r, p, "APP_HOST_02_X", testkit.Canary("steered"))
		f.receipt(p, testkit.Fields{})
		wantFail(t, f.verify(), CheckRecipients, p, "host app-host-01")
		f.remove(p)
		f.remove(p + ".mint")
	}
	wantPass(t, f.verify())
	f.writeSops(
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{f.rcpts[0], h2}},
		testkit.Rule{PathRegex: `^hosts/app-host-01/secrets/db/`, Age: f.rcpts},
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.rcpts})
	split := "hosts/app-host-01/secrets/db/DB_PASSWORD.env.sops"
	testkit.Encrypt(t, f.r, split, "DB_PASSWORD", testkit.Canary("split"))
	f.receipt(split, testkit.Fields{})
	wantPass(t, f.verify())
}
