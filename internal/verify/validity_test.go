package verify

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// withValidBefore adds valid-before to an operator signers entry.
func withValidBefore(entry, date string) string {
	return strings.Replace(entry, " namespaces=", ` valid-before="`+date+`",namespaces=`, 1)
}

// sshVerify cross-checks a signature with ssh-keygen -Y verify at the given time.
func sshVerify(t *testing.T, signers, principal, ns string, message, armored []byte, at string) bool {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "signers"), []byte(signers+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sig"), armored, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-Y", "verify", "-f", filepath.Join(dir, "signers"), "-I", principal, "-n", ns, "-s", filepath.Join(dir, "sig")}
	if at != "" {
		args = append(args, "-O", "verify-time="+at)
	}
	cmd := exec.Command("ssh-keygen", args...)
	cmd.Stdin = bytes.NewReader(message)
	return cmd.Run() == nil
}

// splitSeal splits a seal into its manifest and armored signature.
func splitSeal(t *testing.T, s []byte) ([]byte, []byte) {
	t.Helper()
	i := bytes.Index(s, []byte("\n-----BEGIN SSH SIGNATURE-----"))
	if i < 0 {
		t.Fatalf("not a seal:\n%s", s)
	}
	return s[:i], s[i+1:]
}

// TestVerify_US6_3_ValidBefore: scenario 3. With valid-before on A, a seal A made before that
// date is accepted (judged at sealed_at), one dated after is refused, and the policy and
// .sops.yaml signed by A are refused once the date is past (judged now). Each verdict agrees
// with ssh-keygen -Y verify at the same time.
func TestVerify_US6_3_ValidBefore(t *testing.T) {
	f := newSealFixture(t)
	b := testkit.NewOperatorKey(t)
	aEntry := withValidBefore(aliceEntry(f.op.PublicKey), "20261208Z")
	f.r.WriteOperatorSigners(aEntry, bobEntry(b.PublicKey))
	testkit.SignFile(t, f.r, ".sops.yaml", b.Signer(), testkit.NSSops)

	early, late := hand+"early.env.sops", hand+"late.env.sops"
	f.handDotenv(early)
	earlySeal := f.seal2(early, "2026-12-06T09:10:11Z")
	wantPass(t, f.verify())
	m, sig := splitSeal(t, earlySeal)
	if !sshVerify(t, aEntry, "alice", testkit.NSSeal, m, sig, "20261206091011Z") {
		t.Error("ssh-keygen refuses the seal made before valid-before")
	}

	testkit.EncryptLines(t, f.r, late, "LATE_TOKEN="+testkit.Canary("late"))
	lateSeal := f.seal2(late, "2026-12-09T09:10:11Z")
	wantFail(t, f.verify(), CheckSignature, late+".seal")
	m, sig = splitSeal(t, lateSeal)
	if sshVerify(t, aEntry, "alice", testkit.NSSeal, m, sig, "20261209091011Z") {
		t.Error("ssh-keygen accepts the seal made after valid-before")
	}
	f.remove(late)
	f.remove(late + ".seal")
	wantPass(t, f.verify())

	// The whole-file signatures are judged now, after the date.
	testkit.SignFile(t, f.r, ".sops.yaml", f.op.Signer(), testkit.NSSops)
	wantFail(t, f.verify(), CheckOperatorSignatures, ".sops.yaml")
	if sshVerify(t, aEntry, "alice", testkit.NSSops, f.r.ReadFile(".sops.yaml"), f.r.ReadFile(".sops.yaml.sig"), "") {
		t.Error("ssh-keygen accepts .sops.yaml signed by A after valid-before")
	}
	testkit.SignFile(t, f.r, ".sops.yaml", b.Signer(), testkit.NSSops)

	f.r.WritePolicy(f.policyFor(""))
	testkit.SignFile(t, f.r, ".mintmark/policy.yaml", f.op.Signer(), testkit.NSPolicy)
	wantFail(t, f.verify(), CheckOperatorSignatures, ".mintmark/policy.yaml", "not valid now")
	testkit.SignFile(t, f.r, ".mintmark/policy.yaml", b.Signer(), testkit.NSPolicy)
	wantPass(t, f.verify())
}

// TestVerify_US6_3_ValidAfter: a key not yet valid at a seal's sealed_at is refused.
func TestVerify_US6_3_ValidAfter(t *testing.T) {
	f := newSealFixture(t)
	aEntry := strings.Replace(aliceEntry(f.op.PublicKey), " namespaces=", ` valid-after="20261207Z",namespaces=`, 1)
	b := testkit.NewOperatorKey(t)
	f.r.WriteOperatorSigners(aEntry, bobEntry(b.PublicKey))
	testkit.SignFile(t, f.r, ".sops.yaml", b.Signer(), testkit.NSSops)
	p := hand + "x.env.sops"
	f.handDotenv(p)
	f.seal2(p, "2026-12-06T09:10:11Z")
	wantFail(t, f.verify(), CheckSignature, p+".seal")
	f.seal2(p, "2026-12-08T09:10:11Z")
	wantPass(t, f.verify())
}

// seal2 seals p as alice at the given time.
func (f *sealFixture) seal2(p, at string) []byte {
	f.t.Helper()
	return testkit.Seal(f.t, f.r, p, f.op.Signer(), testkit.SealFields{SealedBy: "alice", SealedAt: at})
}
