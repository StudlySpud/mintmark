package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestVerify_FR013_NoOperatorSigners: without .mintmark/operator_signers, verify says the
// operator check was skipped; a repository with only minted files still passes, and any seal
// fails as having no trusted operator key.
func TestVerify_FR013_NoOperatorSigners(t *testing.T) {
	f := newFixture(t)
	f.mint("DB_PASSWORD", testkit.Fields{})
	res := f.verify()
	wantPass(t, res)
	if !strings.Contains(string(res.Stdout), "operator check skipped") {
		t.Errorf("skipped operator check not reported:\n%s", res.Stdout)
	}
	if js := testkit.Verify(t, f.r.Dir, "--json"); !strings.Contains(string(js.Stdout), `"operator_check": "skipped"`) {
		t.Errorf("JSON lacks operator_check skipped:\n%s", js.Stdout)
	}

	op := testkit.NewOperatorKey(t)
	p := hand + "mail.env.sops"
	testkit.EncryptLines(t, f.r, p, "SMTP_PASSWORD="+testkit.Canary("smtp"))
	testkit.Seal(t, f.r, p, op.Signer(), testkit.SealFields{})
	wantFail(t, f.verify(), CheckSignature, p+".seal", "no operator signers")
}

// TestVerify_FR012_OperatorSignersFlag: --operator-signers names the operator keys; a missing
// file named by the flag, or one that does not parse, cannot run.
func TestVerify_FR012_OperatorSignersFlag(t *testing.T) {
	f := newSealFixture(t)
	p := hand + "mail.env.sops"
	f.handDotenv(p)
	f.seal(p, testkit.SealFields{})
	outside := filepath.Join(t.TempDir(), "operator_signers")
	if err := os.WriteFile(outside, f.r.ReadFile(".mintmark/operator_signers"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.remove(".mintmark/operator_signers")
	wantFail(t, f.verify(), CheckSignature, p+".seal")
	res := f.verify("--operator-signers", outside)
	wantPass(t, res)
	if !strings.Contains(string(res.Stdout), "operator check done") {
		t.Errorf("operator check not reported as done:\n%s", res.Stdout)
	}

	if res := f.verify("--operator-signers", filepath.Join(t.TempDir(), "missing")); res.Code != 2 {
		t.Errorf("missing --operator-signers: exit %d, want 2", res.Code)
	}
	bad := filepath.Join(t.TempDir(), "bad")
	if err := os.WriteFile(bad, []byte("alice ssh-rsa AAAAB3NzaC1yc2E\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := f.verify("--operator-signers", bad); res.Code != 2 {
		t.Errorf("unparseable --operator-signers: exit %d, want 2", res.Code)
	}
}

// TestVerify_FR015_KeyInBothFiles: one key in both the minter's and the operator's signers
// cannot run, naming the key's fingerprint (invariant 7).
func TestVerify_FR015_KeyInBothFiles(t *testing.T) {
	f := newFixture(t)
	f.mint("DB_PASSWORD", testkit.Fields{})
	f.r.WriteOperatorSigners(testkit.OperatorSigner(f.pub))
	res := f.verify()
	if res.Code != 2 {
		t.Fatalf("exit %d, want 2:\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	fp := testkit.Fingerprint(t, writePub(t, f.pub))
	if !strings.Contains(string(res.Stderr), fp) {
		t.Errorf("error does not name %s:\n%s", fp, res.Stderr)
	}
}

// TestVerify_FR012_FromBase: with --base, the operator keys are the base's: a seal by the
// base's key passes; a key the change adds to operator_signers does not vouch for itself.
func TestVerify_FR012_FromBase(t *testing.T) {
	f := newSealFixture(t)
	f.mint("DB_PASSWORD", testkit.Fields{})
	f.r.Commit("base")
	f.r.Branch("change")
	p := hand + "mail.env.sops"
	f.handDotenv(p)
	f.seal(p, testkit.SealFields{})
	wantPass(t, f.verify("--base", "main"))

	added := testkit.NewOperatorKey(t)
	f.r.WriteOperatorSigners(aliceEntry(f.op.PublicKey), strings.Replace(testkit.OperatorSigner(added.PublicKey), "operator ", "bob ", 1))
	testkit.Seal(t, f.r, p, added.Signer(), testkit.SealFields{SealedBy: "bob"})
	if res := f.verify("--base", "main"); res.Code != 1 {
		t.Errorf("a seal by a key the change adds passed:\n%s", res.Stdout)
	}
}

// writePub writes a public key line to a file, for ssh-keygen -l.
func writePub(t *testing.T, pub string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "k.pub")
	if err := os.WriteFile(p, []byte(pub+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}
