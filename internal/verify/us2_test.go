package verify

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// User Story 2: CI refuses a change that would destroy data or vouch for itself. One test per
// acceptance scenario in spec.md, then the edge cases that need --base.

const host2 = "hosts/app-host-02/secrets/myapp/"

// commitBase commits everything as the base (main) and starts a change branch.
func (f *fixture) commitBase() {
	f.t.Helper()
	f.r.Commit("base")
	f.r.Branch("change")
}

// withHost2 adds a second host, encrypted to a recipient of its own.
func (f *fixture) withHost2() {
	f.t.Helper()
	_, r3 := testkit.NewAgeKey(f.t, true)
	f.r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.rcpts},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r3}},
	)
}

// mintAt encrypts NAME at p and writes its receipt.
func (f *fixture) mintAt(p, name string, fields testkit.Fields) {
	f.t.Helper()
	testkit.Encrypt(f.t, f.r, p, name, testkit.Canary(name+p))
	f.receipt(p, fields)
}

// run calls the verifier in-process, to inspect the verdict's changes. Its text and JSON output
// are checked for leaks like the binary's (N2).
func (f *fixture) run(base string) *Verdict {
	f.t.Helper()
	v := Run(Options{Repo: f.r.Dir, Base: base, Repository: testkit.TestRepository})
	var stdout, stderr, js bytes.Buffer
	v.WriteText(&stdout, &stderr)
	if err := v.WriteJSON(&js); err != nil {
		f.t.Fatal(err)
	}
	testkit.CheckNoLeak(f.t, stdout.Bytes(), stderr.Bytes(), js.Bytes())
	return v
}

// expectOKBase asserts a successful run with --base.
func expectOKBase(t *testing.T, res testkit.Result) {
	t.Helper()
	if res.Code != 0 {
		t.Fatalf("exit %d, want 0\nstdout:\n%s\nstderr:\n%s", res.Code, res.Stdout, res.Stderr)
	}
	if !strings.Contains(string(res.Stdout), "verified: ") || strings.Contains(string(res.Stdout), "rotation check skipped") {
		t.Errorf("stdout:\n%s\nwant a verified line and no skipped rotation check", res.Stdout)
	}
}

func expectChanges(t *testing.T, v *Verdict, want ...string) {
	t.Helper()
	var got []string
	for _, c := range v.Changes {
		got = append(got, c.Kind+" "+c.MintedFor+" "+c.Name)
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("changes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerify_US2_1_F46_ForbiddenSecretGivenNewContent(t *testing.T) {
	forbidden := testkit.Fields{Rotation: "forbidden"}
	msg := "MYAPP_DB_KEY for app-host-01 is rotation: forbidden at main"

	t.Run("same path", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_DB_KEY", forbidden)
		f.commitBase()
		f.mint("MYAPP_DB_KEY", forbidden)
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, msg, "mintmark accept")
		expectOK(t, f.verify(), 1) // without --base, history is not compared
	})
	t.Run("new file name", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_DB_KEY", forbidden)
		f.commitBase()
		f.remove(p)
		f.remove(p + ".mint")
		q := host1 + "db.env.sops"
		f.mintAt(q, "MYAPP_DB_KEY", forbidden)
		expectFail(t, f.verify("--base", "main"), CheckRotation, q, msg, "At main it is "+p)
	})
	t.Run("another host's path", func(t *testing.T) {
		f := newFixture(t)
		f.withHost2()
		p := f.mint("MYAPP_DB_KEY", forbidden)
		f.commitBase()
		f.remove(p)
		f.remove(p + ".mint")
		q := host2 + "MYAPP_DB_KEY.env.sops"
		f.mintAt(q, "MYAPP_DB_KEY", forbidden) // still minted_for app-host-01
		expectFail(t, f.verify("--base", "main"), CheckRotation, q, msg)
	})
	t.Run("moved and changed", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_DB_KEY", forbidden)
		f.commitBase()
		q := host1 + "moved/MYAPP_DB_KEY.env.sops"
		f.r.Mv(p, q)
		f.r.Mv(p+".mint", q+".mint")
		f.mintAt(q, "MYAPP_DB_KEY", forbidden)
		expectFail(t, f.verify("--base", "main"), CheckRotation, q, msg)
	})
	t.Run("new receipt, same content", func(t *testing.T) {
		// A changed receipt for unchanged content cannot come from the minter: it is a rotation.
		f := newFixture(t)
		p := f.mint("MYAPP_DB_KEY", forbidden)
		f.commitBase()
		f.receipt(p, testkit.Fields{Rotation: "forbidden", Comment: "Changed."})
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, msg)
	})
	t.Run("forbidden made allowed", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_DB_KEY", forbidden)
		f.commitBase()
		f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "allowed"})
		expectFail(t, f.verify("--base", "main"), CheckRotation, p, msg)
	})
}

// Deleting a forbidden secret now needs a deletion approval (F47, US6; deletion_test.go covers
// the approved case); the summary still lists forbidden deletions first.
func TestVerify_US2_2_F47_DeletingForbiddenSecretNeedsApproval(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	q := f.mint("MYAPP_OLD_TOKEN", testkit.Fields{})
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.commitBase()
	for _, x := range []string{p, p + ".mint", q, q + ".mint"} {
		f.remove(x)
	}
	f.mint("MYAPP_A_NEW_ONE", testkit.Fields{})
	expectFail(t, f.verify("--base", "main"), CheckRotation, p, "mintmark accept "+p)
	v := f.run("main")
	expectChanges(t, v,
		"deleted app-host-01 MYAPP_DB_KEY", // forbidden deletions first
		"added app-host-01 MYAPP_A_NEW_ONE",
		"deleted app-host-01 MYAPP_OLD_TOKEN")
	if d := v.Changes[0]; d.Rotation != "forbidden" || d.FromPath != p || d.Path != "" {
		t.Errorf("deletion %+v", d)
	}
}

func TestVerify_US2_3_F10_AllowedSecretRotates(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	f.commitBase()
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	expectOKBase(t, f.verify("--base", "main"))
	v := f.run("main")
	expectChanges(t, v, "rotated app-host-01 MYAPP_JWT_SECRET")
	if c := v.Changes[0]; c.Path != p || c.FromPath != p {
		t.Errorf("rotation %+v", c)
	}
	if v.RotationCheck != "done" || v.Base == nil || v.Base.Ref != "main" || len(v.Base.Commit) != 40 {
		t.Errorf("rotation check %q, base %+v", v.RotationCheck, v.Base)
	}
}

func TestVerify_US2_4_F59_TrustFileChanged(t *testing.T) {
	for name, change := range map[string]func(f *fixture){
		"allowed_signers edited": func(f *fixture) {
			_, pub := testkit.NewSigningKey(f.t)
			f.r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", f.pub), testkit.AllowedSigner("mint-02", pub))
		},
		"allowed_signers deleted": func(f *fixture) { f.remove(".mintmark/allowed_signers") },
		".sops.yaml edited":       func(f *fixture) { f.withHost2() },
		".sops.yaml deleted":      func(f *fixture) { f.remove(".sops.yaml") },
		"file added under .mintmark/": func(f *fixture) {
			f.r.WriteFile(".mintmark/operator_signers", []byte("# not yet\n"))
		},
		".sops.yaml made a symlink": func(f *fixture) {
			f.r.WriteFile("rules.yaml", f.r.ReadFile(".sops.yaml"))
			f.remove(".sops.yaml")
			if err := os.Symlink("rules.yaml", f.r.Path(".sops.yaml")); err != nil {
				f.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
			f.commitBase()
			change(f)
			res := f.verify("--base", "main")
			lines := strings.SplitN(string(res.Stdout), "\n", 2)
			path := strings.TrimPrefix(lines[0], "FAILED "+CheckTrustFiles+": ")
			if !isTrustFile(path) {
				t.Fatalf("first line %q names no trust file\n%s", lines[0], res.Stdout)
			}
			expectFail(t, res, CheckTrustFiles, path, "trust file changed: needs operator review", `docs/operator-guide.md, "First setup"`)
		})
	}
	t.Run("alone: no other files listed", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.commitBase()
		f.withHost2()
		res := f.verify("--base", "main")
		expectFail(t, res, CheckTrustFiles, ".sops.yaml")
		if strings.Contains(string(res.Stdout), "also touches") {
			t.Errorf("a trust file changed alone lists other files:\n%s", res.Stdout)
		}
	})
	t.Run("many other files are capped", func(t *testing.T) {
		f := newFixture(t)
		f.commitBase()
		f.withHost2()
		for i := range maxListed + 5 {
			f.r.WriteFile(fmt.Sprintf("docs/note%02d.md", i), []byte("note\n"))
		}
		expectFail(t, f.verify("--base", "main"), CheckTrustFiles, ".sops.yaml",
			fmt.Sprintf("touches %d other files", maxListed+5), "  docs/note19.md\n", "  and 5 more")
	})
	t.Run("unchanged trust files pass", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.commitBase()
		expectOKBase(t, f.verify("--base", "main"))
		expectChanges(t, f.run("main"))
	})
}

func TestVerify_US2_5_F59_ChangeCannotVouchForItself(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.commitBase()
	// The change mints with a key of its own and adds that key to allowed_signers.
	key, pub := testkit.NewSigningKey(t)
	f.r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", f.pub), testkit.AllowedSigner("mint-01", pub))
	p := host1 + "MYAPP_EVIL.env.sops"
	testkit.Encrypt(t, f.r, p, "MYAPP_EVIL", testkit.Canary("evil"))
	testkit.Mint(t, f.r, p, key, testkit.Fields{})
	// The failure lists the bundled files: the operator must not merge them with the key.
	expectFail(t, f.verify("--base", "main"), CheckTrustFiles, ".mintmark/allowed_signers",
		"This change also touches 2 other files", "  "+p+"\n", "  "+p+".mint\n", "a change of their own")
	// Without --base the change's own file is all there is, which is why CI must use --base.
	expectOK(t, f.verify(), 2)
	// And the signer list really is the base's: with the trust file restored, the receipt fails.
	f.r.Git("checkout", "main", "--", ".mintmark/allowed_signers")
	expectFail(t, f.verify("--base", "main"), CheckSignature, p+".mint", "not in allowed_signers")
}

func TestVerify_US2_6_F48_NoBaseSaysRotationSkipped(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	res := f.verify()
	expectOK(t, res, 1)
	if v := f.run(""); v.RotationCheck != "skipped" || v.Base != nil || v.Changes != nil {
		t.Errorf("without --base: rotation check %q, base %+v, changes %v", v.RotationCheck, v.Base, v.Changes)
	}
}

func TestVerify_US2_F14_7_TwoReceiptsForOneIdentity(t *testing.T) {
	f := newFixture(t)
	f.withHost2()
	p := f.mint("MYAPP_DB_KEY", testkit.Fields{})
	f.commitBase()
	q := host2 + "MYAPP_DB_KEY.env.sops"
	f.mintAt(q, "MYAPP_DB_KEY", testkit.Fields{}) // minted_for app-host-01, like p
	expectFail(t, f.verify("--base", "main"), CheckRotation, q, "collides with "+p)
}

func TestVerify_US2_F67_RecipientLinesRewrittenForSameSet(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	f.commitBase()
	// Swap the two recipients' lines: the same set and content, but rewritten lines.
	f.edit(p, func(s string) string {
		swap := func(s, a, b string) string {
			va, vb := valueOf(s, a), valueOf(s, b)
			s = replaceLine(s, a+"=", a+"="+vb)
			return replaceLine(s, b+"=", b+"="+va)
		}
		s = swap(s, "sops_age__list_0__map_recipient", "sops_age__list_1__map_recipient")
		return swap(s, "sops_age__list_0__map_enc", "sops_age__list_1__map_enc")
	})
	expectFail(t, f.verify("--base", "main"), CheckRotation, p, "recipient")
	expectOK(t, f.verify(), 1) // a single tree cannot tell
}

func TestVerify_US2_PathArgumentsDoNotNarrowRotation(t *testing.T) {
	f := newFixture(t)
	f.withHost2()
	p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	f.mintAt(host2+"OTHER.env.sops", "OTHER", testkit.Fields{MintedFor: "app-host-02"})
	f.commitBase()
	f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	expectFail(t, f.verify("--base", "main", "hosts/app-host-02"), CheckRotation, p)
}

func TestVerify_US2_FR016_BaseCannotBeRead(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.commitBase()
	expectCannotRun(t, f.verify("--base", "nosuchbranch"), "is not a commit in this repository")
	expectCannotRun(t, f.verify("--base", "-x"), "not a valid ref")
	expectCannotRun(t, f.verify("--base", ""), "--base needs a ref")
	expectCannotRun(t, f.verify("--base", "main", "--base", "main"), "more than once")

	t.Run("no trust files at the base", func(t *testing.T) {
		g := newFixture(t)
		g.r.Commit("empty")
		g.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		g.r.Git("commit", "-q", "--allow-empty", "-m", "second")
		g.r.Git("rm", "-q", "--cached", ".sops.yaml")
		g.r.Git("commit", "-q", "-m", "no rules")
		g.r.Git("checkout", "-q", "-b", "change")
		g.r.Git("add", "-A")
		g.r.Git("commit", "-q", "-m", "rules back")
		expectCannotRun(t, g.verify("--base", "main"), "no .sops.yaml at --base main")
	})

	t.Run("shallow clone", func(t *testing.T) {
		f.r.Git("commit", "-q", "--allow-empty", "-m", "change")
		clone := filepath.Join(t.TempDir(), "clone")
		cmd := exec.Command("git", "clone", "-q", "--depth", "1", "--branch", "change", "file://"+f.r.Dir, clone)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("clone: %v\n%s", err, out)
		}
		base := f.r.Git("rev-parse", "main")
		res := testkit.Verify(t, clone, "--base", base)
		expectCannotRun(t, res, "shallow clone")
		if !strings.Contains(string(res.Stderr), "hint: ") || !strings.Contains(string(res.Stderr), "fetch-depth: 0") {
			t.Errorf("no fetch-the-base hint:\n%s", res.Stderr)
		}
	})
}
