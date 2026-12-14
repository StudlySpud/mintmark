package verify

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// f86Files are the four files a restore brings back together.
var f86Files = []string{".mintmark/policy.yaml", ".mintmark/policy.yaml.sig", ".sops.yaml", ".sops.yaml.sig"}

// snapshotF86 keeps the bytes of the policy, .sops.yaml and their signatures.
func (f *sealFixture) snapshotF86() map[string][]byte {
	out := map[string][]byte{}
	for _, p := range f86Files {
		out[p] = f.r.ReadFile(p)
	}
	return out
}

// resignedSops appends extra to .sops.yaml, which assigns the same recipients, and signs it
// with the policy stamped with the next serial and its hash, as mintmark sign does.
func (f *sealFixture) resignedSops(extra string) {
	f.t.Helper()
	f.r.WriteFile(".sops.yaml", append(f.r.ReadFile(".sops.yaml"), extra...))
	f.signSops(f.op.Signer())
	f.r.StampPolicy()
	testkit.SignFile(f.t, f.r, ".mintmark/policy.yaml", f.op.Signer(), testkit.NSPolicy)
}

// twoSignedPairs signs a first policy and .sops.yaml, keeps them, then signs a second pair (the
// next serial) and commits that as the base.
func twoSignedPairs(t *testing.T) (*sealFixture, map[string][]byte) {
	f := newSealFixture(t)
	f.writePolicy(f.policyFor(""))
	f.mint("DB_PASSWORD", testkit.Fields{})
	wantPass(t, f.verify())
	old := f.snapshotF86()
	f.resignedSops("# the second .sops.yaml\n")
	wantPass(t, f.verify())
	f.commitBase()
	return f, old
}

// TestVerify_F86_HashMismatch: US5 scenario 2. A .sops.yaml the policy does not name fails check
// 8, even with both signatures valid, with and without --base.
func TestVerify_F86_HashMismatch(t *testing.T) {
	f := newSealFixture(t)
	f.writePolicy(f.policyFor(""))
	f.mint("DB_PASSWORD", testkit.Fields{})
	f.commitBase()
	f.r.WriteFile(".sops.yaml", append(f.r.ReadFile(".sops.yaml"), "# changed\n"...))
	f.signSops(f.op.Signer()) // signed alone, as sign now refuses to
	wantFail(t, f.verify(), CheckOperatorSignatures, ".sops.yaml", "sops_config_sha256")
	wantFail(t, f.verify("--base", "main"), CheckOperatorSignatures, ".sops.yaml", "sops_config_sha256")
}

// TestVerify_F86_RestoredSopsAlone: US5 scenario 3. An older signed .sops.yaml brought back with
// its old signature fails: the policy names the newer one.
func TestVerify_F86_RestoredSopsAlone(t *testing.T) {
	f, old := twoSignedPairs(t)
	f.r.WriteFile(".sops.yaml", old[".sops.yaml"])
	f.r.WriteFile(".sops.yaml.sig", old[".sops.yaml.sig"])
	wantFail(t, f.verify("--base", "main"), CheckOperatorSignatures, ".sops.yaml", "older signed .sops.yaml may have been restored")
}

// TestVerify_F86_RestoredPair: US5 scenario 3. The older policy and .sops.yaml brought back
// together, every signature valid, fail with --base: the serial goes down.
func TestVerify_F86_RestoredPair(t *testing.T) {
	f, old := twoSignedPairs(t)
	for p, b := range old {
		f.r.WriteFile(p, b)
	}
	wantPass(t, f.verify()) // on its own the old pair is consistent
	wantFail(t, f.verify("--base", "main"), CheckOperatorSignatures, ".mintmark/policy.yaml",
		"is not greater than the base's", "an older policy may have been restored")

	// The same serial, re-signed with other content, is no better.
	f2, _ := twoSignedPairs(t)
	f2.r.WriteFile(".mintmark/policy.yaml", append(f2.r.ReadFile(".mintmark/policy.yaml"), "# edited, serial kept\n"...))
	testkit.SignFile(t, f2.r, ".mintmark/policy.yaml", f2.op.Signer(), testkit.NSPolicy)
	wantFail(t, f2.verify("--base", "main"), CheckOperatorSignatures, ".mintmark/policy.yaml", "is not greater than")
}

// TestVerify_F86_FirstPolicyAnySerial: US5 scenario 6. A first policy, with none in the base,
// passes whatever its serial; a later one with a greater serial passes too.
func TestVerify_F86_FirstPolicyAnySerial(t *testing.T) {
	f := newSealFixture(t)
	f.mint("DB_PASSWORD", testkit.Fields{})
	f.commitBase()
	f.writePolicy("serial: 42\n" + f.policyFor(""))
	wantPass(t, f.verify("--base", "main"))
	f.r.Commit("first policy")
	f.r.Branch("next")
	f.resignedSops("# the next .sops.yaml\n")
	wantPass(t, f.verify("--base", "change"))
}

// TestVerify_F86_WrongRepository: a validly signed policy for another repository fails check 8
// when --repository names this one, with or without --base.
func TestVerify_F86_WrongRepository(t *testing.T) {
	f := newSealFixture(t)
	f.writePolicy("repository: acme/other\n" + f.policyFor(""))
	f.mint("DB_PASSWORD", testkit.Fields{})
	wantPass(t, f.verify()) // no repository to compare with
	wantFail(t, f.verify("--repository", testkit.TestRepository), CheckOperatorSignatures, ".mintmark/policy.yaml",
		"is for repository acme/other, not "+testkit.TestRepository, "cannot be copied from another repository")
	f.commitBase()
	wantFail(t, f.verify("--base", "main"), CheckOperatorSignatures, ".mintmark/policy.yaml", "acme/other")
	wantPass(t, f.verify("--base", "main", "--repository", "acme/other"))
}

// optsRun runs verify in process with options of the test's own, checking the output for leaks
// as fixture.run does.
type optsRun struct{ t *testing.T }

func (o optsRun) run(opts Options) *Verdict {
	o.t.Helper()
	v := Run(opts)
	var stdout, stderr, js bytes.Buffer
	v.WriteText(&stdout, &stderr)
	if err := v.WriteJSON(&js); err != nil {
		o.t.Fatal(err)
	}
	testkit.CheckNoLeak(o.t, stdout.Bytes(), stderr.Bytes(), js.Bytes())
	return v
}

// TestVerify_F86_BaseNeedsRepository: --base without --repository, or with a name that is not a
// repository name, is a usage error before anything is read.
func TestVerify_F86_BaseNeedsRepository(t *testing.T) {
	f := newSealFixture(t)
	f.writePolicy(f.policyFor(""))
	f.commitBase()
	for name, opts := range map[string]Options{
		"no --repository": {Repo: f.r.Dir, Base: "main"},
		"not a name":      {Repo: f.r.Dir, Base: "main", Repository: "acme"},
		"a URL":           {Repo: f.r.Dir, Repository: "https://example.com/acme/app"},
	} {
		v := optsRun{t}.run(opts)
		if v.Failure == nil || v.Failure.Check != CheckUsage {
			t.Errorf("%s: %+v, want a usage error", name, v.Failure)
		} else if !strings.Contains(v.Failure.Message, "--repository") {
			t.Errorf("%s: %q does not name --repository", name, v.Failure.Message)
		}
	}
}

// TestVerify_F86_PolicyOutsideRepoWithBase: with --base, a policy given by a path outside the
// repository cannot be compared with the base's, and fails.
func TestVerify_F86_PolicyOutsideRepoWithBase(t *testing.T) {
	f := newSealFixture(t)
	f.writePolicy(f.policyFor(""))
	f.mint("DB_PASSWORD", testkit.Fields{})
	f.commitBase()
	outside := t.TempDir()
	for _, p := range []string{".mintmark/policy.yaml", ".mintmark/policy.yaml.sig"} {
		name := outside + "/" + p[strings.LastIndex(p, "/")+1:]
		if err := os.WriteFile(name, f.r.ReadFile(p), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wantFail(t, f.verify("--base", "main", "--policy", outside+"/policy.yaml"), CheckOperatorSignatures,
		outside+"/policy.yaml", "outside the repository")
}
