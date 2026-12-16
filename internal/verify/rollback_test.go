package verify

import (
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestVerify_J1_F46_OlderReceipt: verify --base refuses new content whose receipt was minted
// before the receipt it replaces, unless the operator approved exactly that rollback (F83): an
// older genuine file and receipt put back is how a value replayed from the repository's history
// arrives (phase 3 re-review J1). The same second passes, and so does a newer receipt
// (TestVerify_US2_3_F10_AllowedSecretRotates).
func TestVerify_J1_F46_OlderReceipt(t *testing.T) {
	for _, c := range []struct {
		what     string
		rotation string
		oldAt    string
		approval string // "", "match" or "other" (for different content)
		pass     bool
	}{
		{"allowed secret, older pair put back", "allowed", "2026-12-01T00:00:00Z", "", false},
		{"forbidden secret, older pair put back", "forbidden", "2026-12-01T00:00:00Z", "", false},
		{"one second older", "allowed", "2026-12-09T23:59:59Z", "", false},
		{"same second", "allowed", "2026-12-10T00:00:00Z", "", true},
		{"allowed secret, signed rollback", "allowed", "2026-12-01T00:00:00Z", "match", true},
		{"forbidden secret, signed rollback", "forbidden", "2026-12-01T00:00:00Z", "match", true},
		{"approval for other content", "allowed", "2026-12-01T00:00:00Z", "other", false},
	} {
		t.Run(c.what, func(t *testing.T) {
			f := newSealFixture(t)
			p := f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: c.rotation, MintedAt: c.oldAt})
			oldFile, oldReceipt := f.r.ReadFile(p), f.r.ReadFile(p+".mint")
			f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: c.rotation, MintedAt: "2026-12-10T00:00:00Z"})
			cur := testkit.ContentHash(f.r.ReadFile(p))
			f.r.Commit("base")
			f.r.Branch("rollback")
			f.r.WriteFile(p, oldFile)
			f.r.WriteFile(p+".mint", oldReceipt)
			to := testkit.ContentHash(oldFile)
			switch c.approval {
			case "match":
				f.approve(p, testkit.ApprovalFields{FromSHA256: cur, ToSHA256: to, Reason: "the rotation broke the host"})
			case "other":
				f.approve(p, testkit.ApprovalFields{FromSHA256: cur, ToSHA256: strings.Repeat("ab", 32)})
			}
			res := f.verify("--base", "main")
			testkit.CheckNoLeak(t, res.Stdout, res.Stderr)
			if c.pass {
				expectOKBase(t, res)
				if c.approval == "match" && !strings.Contains(string(res.Stdout), "approved: the rotation broke the host") {
					t.Errorf("the summary does not show the approved rollback:\n%s", res.Stdout)
				}
				return
			}
			want := []string{"before the one it replaces", "replayed", "mintmark accept " + p}
			if c.approval == "other" {
				want = []string{"before the one it replaces", "does not match this change"}
			}
			expectFail(t, res, CheckRotation, p, want...)
		})
	}
}
