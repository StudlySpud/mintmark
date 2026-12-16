package verify

import (
	"regexp"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// User Story 3: a reviewer reads a summary instead of ciphertext.

// summaryOf returns the summary lines of a --base run's output, with runs of spaces collapsed,
// and the commit abbreviation replaced by "C".
func summaryOf(t *testing.T, out []byte) []string {
	t.Helper()
	var lines []string
	in := false
	spaces := regexp.MustCompile(` {2,}`)
	for _, l := range strings.Split(string(out), "\n") {
		switch {
		case strings.HasPrefix(l, "changes since "):
			in = true
			lines = append(lines, regexp.MustCompile(`\([0-9a-f]{7}\)`).ReplaceAllString(l, "(C)"))
		case in && strings.HasPrefix(l, "  "):
			lines = append(lines, "  "+spaces.ReplaceAllString(strings.TrimSpace(l), " | "))
		default:
			in = false
		}
	}
	return lines
}

func expectSummary(t *testing.T, out []byte, want ...string) {
	t.Helper()
	got := summaryOf(t, out)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("summary:\n%s\nwant:\n%s\nfull output:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"), out)
	}
}

func TestVerify_US3_1_F14_SummaryOrder(t *testing.T) {
	f := newSealFixture(t)
	f.withHost2()
	f.signSops(f.op.Signer())
	dataKey := f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden"})
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	old := f.mint("MYAPP_OLD_TOKEN", testkit.Fields{})
	sess := f.mint("MYAPP_SESSION_KEY", testkit.Fields{})
	zold := host2 + "ZZ_OLD.env.sops"
	f.mintAt(zold, "ZZ_OLD", testkit.Fields{MintedFor: "app-host-02"})
	f.commitBase()

	dataHash := testkit.ContentHash(f.r.ReadFile(dataKey))
	for _, p := range []string{dataKey, old, zold} {
		f.remove(p)
		f.remove(p + ".mint")
	}
	testkit.ApproveDeletion(t, f.r, f.op.Signer(), testkit.DeletionFields{MintedFor: "app-host-01", Name: "MYAPP_DATA_KEY",
		DeletedSHA256: dataHash, Reason: "service retired", AcceptedBy: "alice"})
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{}) // rotated
	added2 := host2 + "OTHER_API_KEY.env.sops"
	f.mintAt(added2, "OTHER_API_KEY", testkit.Fields{MintedFor: "app-host-02"})
	added1 := f.mint("MYAPP_NEW", testkit.Fields{})
	moved := host1 + "session/MYAPP_SESSION_KEY.env.sops"
	f.r.Mv(sess, moved)
	f.r.Mv(sess+".mint", moved+".mint")

	res := f.verify("--base", "main")
	expectOKBase(t, res)
	expectSummary(t, res.Stdout,
		"changes since main (C):",
		"  APPROVED DELETION (rotation: forbidden, by alice: service retired) | app-host-01 | MYAPP_DATA_KEY | was "+dataKey,
		"  added | app-host-01 | MYAPP_NEW | "+added1,
		"  added | app-host-02 | OTHER_API_KEY | "+added2,
		"  rotated | app-host-01 | MYAPP_JWT_SECRET",
		"  moved | app-host-01 | MYAPP_SESSION_KEY | "+moved+", moved from "+sess+"; minted for app-host-01",
		"  deleted | app-host-01 | MYAPP_OLD_TOKEN | was "+old,
		"  deleted | app-host-02 | ZZ_OLD | was "+zold,
	)
	if !strings.HasSuffix(string(res.Stdout), "verified: 4 secret files, 4 receipts\n") {
		t.Errorf("the verified line must come last:\n%s", res.Stdout)
	}
}

func TestVerify_US3_NoChanges(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.commitBase()
	f.r.WriteFile("README.md", []byte("docs change only\n"))
	res := f.verify("--base", "main")
	expectOKBase(t, res)
	expectSummary(t, res.Stdout, "changes since main (C):", "  no changes to secret files")
}

func TestVerify_US3_SummaryFollowsRotationFailureOnly(t *testing.T) {
	t.Run("after a rotation failure", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.commitBase()
		f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "allowed"}) // also claims allowed: still forbidden
		added := f.mint("MYAPP_ZNEW", testkit.Fields{})
		res := f.verify("--base", "main")
		expectFail(t, res, CheckRotation, p)
		// The summary is complete: changes after the failing one are classified too.
		expectSummary(t, res.Stdout,
			"changes since main (C):",
			"  added | app-host-01 | MYAPP_ZNEW | "+added,
			"  ROTATED (rotation: forbidden) | app-host-01 | MYAPP_DB_KEY",
		)
	})
	t.Run("not after an earlier failure", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
		f.commitBase()
		f.edit(p, func(s string) string { return s + "MYAPP_EXTRA=x\n" })
		res := f.verify("--base", "main")
		if res.Code != 1 || strings.Contains(string(res.Stdout), "changes since") {
			t.Errorf("exit %d; a failure before rotation prints no summary:\n%s", res.Code, res.Stdout)
		}
	})
}
