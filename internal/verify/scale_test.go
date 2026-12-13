package verify

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// SC-005: verifying a repository of 1,000 secret files with --base takes under 10 seconds. The
// files are real: each encrypted by the pinned sops and its receipt signed by ssh-keygen.

const scaleFiles = 1000

// scaleRepo builds a repository of n minted files on main, then a change that rotates, adds and
// deletes a few, so that --base compares every file.
func scaleRepo(tb testing.TB, n int) *fixture {
	tb.Helper()
	f := newFixture(tb)
	paths := make([]string, n)
	for i := range n {
		name := fmt.Sprintf("SVC%03d_SECRET_%04d", i/10, i)
		paths[i] = fmt.Sprintf("%ssvc%03d/%s.env.sops", host1, i/10, name)
		rot := "allowed"
		if i%4 == 0 {
			rot = "forbidden"
		}
		f.mintAt(paths[i], name, testkit.Fields{Rotation: rot})
	}
	f.commitBase()
	for i := 1; i < 40; i += 4 { // rotate ten allowed secrets
		f.mintAt(paths[i], fmt.Sprintf("SVC%03d_SECRET_%04d", i/10, i), testkit.Fields{})
	}
	for i := 2; i < 40; i += 4 { // delete ten
		f.remove(paths[i])
		f.remove(paths[i] + ".mint")
	}
	for i := range 10 { // add ten
		name := fmt.Sprintf("NEW_SECRET_%02d", i)
		f.mintAt(host1+"new/"+name+".env.sops", name, testkit.Fields{})
	}
	return f
}

func TestVerify_SC005_ThousandFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("builds 1,000 minted files; run without -short (CI does)")
	}
	f := scaleRepo(t, scaleFiles)
	res := f.verify("--base", "main")
	expectOKBase(t, res)
	if want := fmt.Sprintf("verified: %d secret files, %d receipts\n", scaleFiles, scaleFiles); string(res.Stdout[len(res.Stdout)-len(want):]) != want {
		t.Errorf("output does not end %q:\n%s", want, res.Stdout[max(0, len(res.Stdout)-300):])
	}
	if got := len(f.run("main").Changes); got != 30 {
		t.Errorf("%d changes, want 30 (10 rotated, 10 deleted, 10 added)", got)
	}
	t.Logf("verify --base on %d files: %v", scaleFiles, res.Elapsed)
	if res.Elapsed > 10*time.Second {
		t.Errorf("verify --base took %v on %d files, over SC-005's 10 s", res.Elapsed, scaleFiles)
	}
}

// BenchmarkVerify1000 measures verify --base on the same repository, in-process.
func BenchmarkVerify1000(b *testing.B) {
	f := scaleRepo(b, scaleFiles)
	b.ResetTimer()
	for range b.N {
		if v := f.run("main"); v.Result != ResultVerified {
			b.Fatalf("result %s: %+v", v.Result, v.Failure)
		}
	}
}

// SC-006: 1,000 files, half of them sealed hand-written files, with --base and the operator
// check, also verify in under 10 seconds.
func TestVerify_SC006_HalfSealed(t *testing.T) {
	if testing.Short() {
		t.Skip("builds 1,000 secret files; run without -short (CI does)")
	}
	f := newSealFixture(t)
	for i := range scaleFiles {
		name := fmt.Sprintf("SVC%03d_SECRET_%04d", i/10, i)
		p := fmt.Sprintf("%ssvc%03d/%s.env.sops", host1, i/10, name)
		if i%2 == 0 {
			f.mintAt(p, name, testkit.Fields{})
			continue
		}
		testkit.Encrypt(t, f.r, p, name, testkit.Canary(name))
		f.seal(p, testkit.SealFields{})
	}
	f.commitBase()
	for i := 1; i < 40; i += 4 { // change ten sealed files
		name := fmt.Sprintf("SVC%03d_SECRET_%04d", i/10, i)
		p := fmt.Sprintf("%ssvc%03d/%s.env.sops", host1, i/10, name)
		testkit.Encrypt(t, f.r, p, name, testkit.Canary(name+"2"))
		f.seal(p, testkit.SealFields{})
	}
	res := f.verify("--base", "main")
	expectOKBase(t, res)
	if want := fmt.Sprintf("%d receipts, %d seals", scaleFiles/2, scaleFiles/2); !strings.Contains(string(res.Stdout), want) {
		t.Errorf("output lacks %q:\n%s", want, res.Stdout[max(0, len(res.Stdout)-300):])
	}
	t.Logf("verify --base on %d files, half sealed: %v", scaleFiles, res.Elapsed)
	if res.Elapsed > 10*time.Second {
		t.Errorf("verify --base took %v, over SC-006's 10 s", res.Elapsed)
	}
}
