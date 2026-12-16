package verify

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// verify --staged (issue #11, contracts/verify-staged.md): the files staged for the next commit,
// read from Git's index and object store, never the working tree.

// TestVerify_Staged_EveryCheck runs, in staged mode, a test of every check: each stages its
// whole working tree and verifies the index, so every check must give the same answer there.
func TestVerify_Staged_EveryCheck(t *testing.T) {
	stagedMode = true
	t.Cleanup(func() { stagedMode = false })
	for name, fn := range map[string]func(*testing.T){
		"good tree":                 TestVerify_US1_1_GoodTreePasses_F48,
		"env-plaintext":             TestVerify_US1_FR014a_EnvFile,
		"pairing":                   TestVerify_US1_2_F14_1_SOPSFileWithoutReceipt,
		"signature":                 TestVerify_US1_3_F14_2_Signature,
		"content-hash":              TestVerify_US1_4_F14_3_ContentChanged,
		"parse":                     TestVerify_US1_7_F14_5_StrictParsing,
		"names":                     TestVerify_US1_8_F14_6_Names,
		"duplicates":                TestVerify_US1_9_F14_9_Duplicates,
		"line-endings":              TestVerify_US1_10_F60_CarriageReturn,
		"receipt":                   TestVerify_US1_Edge_F61_UnknownReceiptVersion,
		"recipients":                TestVerify_H1_FileHeldToItsHostsRecipients,
		"rotation":                  TestVerify_US2_1_F46_ForbiddenSecretGivenNewContent,
		"deleting forbidden":        TestVerify_US2_2_F47_DeletingForbiddenSecretNeedsApproval,
		"trust-files":               TestVerify_US2_4_F59_TrustFileChanged,
		"cannot vouch for itself":   TestVerify_US2_5_F59_ChangeCannotVouchForItself,
		"operator-signatures":       TestVerify_US3_1_SopsSignature,
		"unsigned trust change":     TestVerify_US3_3_UnsignedChangeFails,
		"seal":                      TestVerify_US2_SealParsedStrictly,
		"policy hash":               TestVerify_F86_HashMismatch,
		"approval":                  TestVerify_US4_7_InertApprovals,
		"re-key":                    TestVerify_US4_2_F67_RekeyWithBase,
		"index":                     TestVerify_FR026_Check11_Index,
		"deletion":                  TestVerify_US6_AC1_AC2_Deletion,
		"minted-file seal":          TestVerify_US7_AC2_Vouched,
		"symlinked trust file":      TestVerify_Review_F59_SymlinkRetargeted,
		"two receipts, one secret":  TestVerify_US2_F14_7_TwoReceiptsForOneIdentity,
		"allowed secret rotates":    TestVerify_US2_3_F10_AllowedSecretRotates,
		"move to another host":      TestVerify_US4_4_F69_MoveToAnotherHost,
		"copy without re-key fails": TestVerify_US4_5_F69_CopyWithoutRekeyFails,
	} {
		t.Run(name, fn)
	}
}

// The index is what is checked: a change made after git add is not seen, and a staged change
// is seen even when the working tree has been put back.
func TestVerify_Staged_ReadsTheIndexNotTheWorkingTree(t *testing.T) {
	t.Run("edited after add", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.r.Git("add", "-A")
		f.edit(p, func(s string) string { return replaceLine(s, "sops_version=", "sops_version=3.13.4") })
		expectOK(t, f.verify("--staged"), 1)
		expectFail(t, f.verify(), CheckContentHash, p)
	})
	t.Run("staged, then put back in the working tree", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		good := f.r.ReadFile(p)
		f.edit(p, func(s string) string { return replaceLine(s, "sops_version=", "sops_version=3.13.4") })
		f.r.Git("add", "-A")
		f.r.WriteFile(p, good)
		expectFail(t, f.verify("--staged"), CheckContentHash, p)
		expectOK(t, f.verify(), 1)
	})
	t.Run("not staged", func(t *testing.T) {
		f := newFixture(t)
		f.r.Git("add", "-A")
		p := host1 + "MYAPP_JWT_SECRET.env.sops"
		testkit.Encrypt(t, f.r, p, "MYAPP_JWT_SECRET", testkit.Canary("x")) // no receipt, not staged
		expectOK(t, f.verify("--staged"), 0)
		expectFail(t, f.verify(), CheckPairing, p)
	})
	t.Run("trust file broken only in the working tree", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.r.Git("add", "-A")
		f.r.WriteFile(".sops.yaml", []byte("creation_rules: [\n"))
		f.r.WriteFile(".mintmark/allowed_signers", []byte("not a key\n"))
		expectOK(t, f.verify("--staged"), 1)
	})
	t.Run("intent to add is not committed", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		for _, commit := range []bool{false, true} { // before the first commit, and after one
			if commit {
				f.r.Commit("base")
			}
			p := host1 + "draft.env.sops"
			f.r.WriteFile(p, []byte("not encrypted yet\n"))
			f.r.Git("add", "-A")
			f.r.Git("rm", "--cached", "--quiet", p)
			f.r.Git("add", "-N", p)
			expectOK(t, f.verify("--staged"), 1)
			// A real empty file, staged, is in the commit and is checked.
			f.r.WriteFile(p, nil)
			f.r.Git("add", p)
			expectFail(t, f.verify("--staged"), CheckPairing, p)
			f.remove(p)
			f.r.Git("rm", "--cached", "--quiet", p)
		}
	})
	t.Run("staged deletion", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.r.Commit("base")
		f.r.Git("rm", "--cached", "--quiet", p+".mint") // still in the working tree
		expectFail(t, f.verify("--staged"), CheckPairing, p)
		expectOK(t, f.verify(), 1)
	})
}

// --base HEAD, as the pre-commit hook runs it: the change is HEAD to the index.
func TestVerify_Staged_BaseHEAD(t *testing.T) {
	forbidden := testkit.Fields{Rotation: "forbidden"}
	f := newFixture(t)
	p := f.mint("MYAPP_DB_KEY", forbidden)
	f.r.Commit("base")
	expectOKBase(t, f.verify("--staged", "--base", "HEAD"))
	f.mint("MYAPP_DB_KEY", forbidden)
	expectOKBase(t, f.verify("--staged", "--base", "HEAD")) // not staged yet
	f.r.Git("add", "-A")
	expectFail(t, f.verify("--staged", "--base", "HEAD"), CheckRotation, p, "rotation: forbidden at HEAD")
}

// A repository's first commit: --base HEAD has nothing to compare with, and says so on stderr.
func TestVerify_Staged_NoCommits(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.r.Git("add", "-A")
	for _, args := range [][]string{{"--staged", "--base", "HEAD"}, {"--staged", "--base", "HEAD", "--json"}} {
		res := f.verify(args...)
		if res.Code != 0 {
			t.Fatalf("%v: exit %d\nstdout:\n%s\nstderr:\n%s", args, res.Code, res.Stdout, res.Stderr)
		}
		if !strings.Contains(string(res.Stderr), "no commits yet, so --base HEAD has nothing to compare with") {
			t.Fatalf("%v: stderr does not say there is no base:\n%s", args, res.Stderr)
		}
	}
	// Any other base that does not exist is still an error.
	expectCannotRun(t, f.verify("--staged", "--base", "main"), "not a commit")
}

func TestVerify_Staged_UnresolvedConflicts(t *testing.T) {
	f := newFixture(t)
	f.r.WriteFile("notes.txt", []byte("one\n"))
	f.r.Commit("base")
	f.r.Branch("other")
	f.r.WriteFile("notes.txt", []byte("two\n"))
	f.r.Commit("other")
	f.r.Checkout("main")
	f.r.WriteFile("notes.txt", []byte("three\n"))
	f.r.Commit("main")
	merge := exec.Command("git", "merge", "--quiet", "other")
	merge.Dir = f.r.Dir
	// An identity, as testkit gives its own git runs: without one (as in CI) git refuses to merge
	// at all, leaving no conflict in the index.
	merge.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Mintmark Test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Mintmark Test", "GIT_COMMITTER_EMAIL=test@example.com")
	if out, err := merge.CombinedOutput(); err == nil || !strings.Contains(string(out), "CONFLICT") {
		t.Fatalf("the merge did not conflict (%v):\n%s", err, out)
	}
	expectCannotRun(t, f.verify("--staged"), "the index has unresolved merge conflicts")
}

func TestVerify_Staged_Usage(t *testing.T) {
	f := newFixture(t)
	f.r.Git("add", "-A")
	for _, args := range [][]string{
		{"--staged", host1},
		{"--staged", "--", host1},
		{"--staged", "--signed-by", "SHA256:abc"},
	} {
		res := f.verify(args...)
		if res.Code != 2 || !strings.Contains(string(res.Stderr), "usage:") {
			t.Fatalf("%v: exit %d, want 2 with usage\nstderr:\n%s", args, res.Code, res.Stderr)
		}
	}
}
