package verify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// signedByFixture is a repository whose policy, .sops.yaml and two seals are signed by alice's
// key A, with bob's key B trusted too.
type signedByFixture struct {
	*sealFixture
	b     testkit.OperatorKey
	seals []string
}

func newSignedByFixture(t *testing.T) *signedByFixture {
	t.Helper()
	f := &signedByFixture{sealFixture: newSealFixture(t), b: testkit.NewOperatorKey(t)}
	f.r.WriteOperatorSigners(aliceEntry(f.op.PublicKey), bobEntry(f.b.PublicKey))
	f.writePolicy(f.policyFor(""))
	for _, n := range []string{"smtp.env.sops", "vendor.env.sops"} {
		p := hand + n
		testkit.EncryptLines(t, f.r, p, strings.ToUpper(strings.TrimSuffix(n, ".env.sops"))+"_TOKEN="+testkit.Canary(n))
		f.seal(p, testkit.SealFields{})
		f.seals = append(f.seals, p+".seal")
	}
	return f
}

func bobEntry(pub string) string {
	return strings.Replace(testkit.OperatorSigner(pub), "operator ", "bob ", 1)
}

// resignWithB re-signs everything as bob, as sign --all-seals and sign do.
func (f *signedByFixture) resignWithB() {
	f.t.Helper()
	testkit.SignFile(f.t, f.r, ".mintmark/policy.yaml", f.b.Signer(), testkit.NSPolicy)
	testkit.SignFile(f.t, f.r, ".sops.yaml", f.b.Signer(), testkit.NSSops)
	for _, s := range f.seals {
		testkit.Seal(f.t, f.r, strings.TrimSuffix(s, ".seal"), f.b.Signer(), testkit.SealFields{SealedBy: "bob"})
	}
}

func signedByJSON(t *testing.T, res testkit.Result) SignedByResult {
	t.Helper()
	var got SignedByResult
	if err := json.Unmarshal(res.Stdout, &got); err != nil {
		t.Fatalf("--signed-by --json is not JSON: %v\n%s", err, res.Stdout)
	}
	return got
}

// TestVerify_US6_1_SignedByLists: scenario 1. --signed-by lists exactly the policy, .sops.yaml
// and seals whose signature is by the key, each saying it verifies, in text and JSON; exit 0.
func TestVerify_US6_1_SignedByLists(t *testing.T) {
	f := newSignedByFixture(t)
	wantPass(t, f.verify())
	fpA := f.op.Fingerprint(t)

	res := f.verify("--signed-by", fpA)
	if res.Code != 0 {
		t.Fatalf("exit %d, want 0:\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	out := string(res.Stdout)
	for _, want := range []string{"policy      .mintmark/policy.yaml (verifies)", "sops-config .sops.yaml (verifies)",
		"seal        " + f.seals[0] + " (verifies)", "seal        " + f.seals[1] + " (verifies)", "4 files are signed by " + fpA} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}

	got := signedByJSON(t, f.verify("--signed-by", fpA, "--json"))
	want := SignedByResult{Format: SignedByFormat, Fingerprint: fpA, Files: []SignedFile{
		{".mintmark/policy.yaml", KindPolicy, true}, {".sops.yaml", KindSopsConfig, true},
		{f.seals[0], KindSeal, true}, {f.seals[1], KindSeal, true}}}
	if !equalSignedBy(got, want) {
		t.Errorf("JSON:\n got %+v\nwant %+v", got, want)
	}

	// B signed nothing yet.
	res = f.verify("--signed-by", f.b.Fingerprint(t))
	if res.Code != 0 || !strings.Contains(string(res.Stdout), "Nothing in this repository is signed by") {
		t.Errorf("B lists something:\n%s%s", res.Stdout, res.Stderr)
	}
}

// TestVerify_US6_2_EmptyAfterResign: scenario 2. After re-signing everything with B, A signed
// nothing; B signed all four, and verify passes with A gone from the signers.
func TestVerify_US6_2_EmptyAfterResign(t *testing.T) {
	f := newSignedByFixture(t)
	fpA := f.op.Fingerprint(t)
	f.resignWithB()
	wantPass(t, f.verify())

	if got := signedByJSON(t, f.verify("--signed-by", fpA, "--json")); len(got.Files) != 0 {
		t.Errorf("A still listed for %+v", got.Files)
	}
	if got := signedByJSON(t, f.verify("--signed-by", f.b.Fingerprint(t), "--json")); len(got.Files) != 4 {
		t.Errorf("B lists %d files, want 4: %+v", len(got.Files), got.Files)
	}

	f.r.WriteOperatorSigners(bobEntry(f.b.PublicKey))
	wantPass(t, f.verify())
}

// TestVerify_US6_SignedByUntrusted: a key no longer (or never) trusted is still listed, by the
// key in each signature, and said not to verify.
func TestVerify_US6_SignedByUntrusted(t *testing.T) {
	f := newSignedByFixture(t)
	fpA := f.op.Fingerprint(t)
	f.r.WriteOperatorSigners(bobEntry(f.b.PublicKey))
	got := signedByJSON(t, f.verify("--signed-by", fpA, "--json"))
	if len(got.Files) != 4 {
		t.Fatalf("listed %d files, want 4: %+v", len(got.Files), got.Files)
	}
	for _, sf := range got.Files {
		if sf.Verifies {
			t.Errorf("%s said to verify with A untrusted", sf.Path)
		}
	}
	if out := string(f.verify("--signed-by", fpA).Stdout); !strings.Contains(out, "does not verify against the operator signers") {
		t.Errorf("text does not say it fails to verify:\n%s", out)
	}
}

// TestVerify_US6_SignedByUsage: a fingerprint not as ssh-keygen prints it, paths, or a flag of
// the check mode cannot run (exit 2).
func TestVerify_US6_SignedByUsage(t *testing.T) {
	f := newSignedByFixture(t)
	for _, args := range [][]string{
		{"--signed-by", "AAAA"},
		{"--signed-by", f.op.Fingerprint(t), hand},
		{"--signed-by", f.op.Fingerprint(t), "--base", "main"},
	} {
		if res := f.verify(args...); res.Code != 2 {
			t.Errorf("%v: exit %d, want 2:\n%s%s", args, res.Code, res.Stdout, res.Stderr)
		}
	}
}

func equalSignedBy(a, b SignedByResult) bool {
	if a.Format != b.Format || a.Fingerprint != b.Fingerprint || len(a.Files) != len(b.Files) {
		return false
	}
	for i := range a.Files {
		if a.Files[i] != b.Files[i] {
			return false
		}
	}
	return true
}

// TestVerify_Review_SignedByApprovals: review finding: --signed-by lists the approvals a key
// signed too, so a key about to be retired is not reported as signing nothing while an
// approval still depends on it.
func TestVerify_Review_SignedByApprovals(t *testing.T) {
	f := newSignedByFixture(t)
	f.resignWithB()
	minted := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.approve(minted, testkit.ApprovalFields{MintedFor: "app-host-01", Name: "MYAPP_JWT_SECRET",
		FromSHA256: strings.Repeat("a", 64), ToSHA256: strings.Repeat("c", 64)})
	wantPass(t, f.verify())

	res := f.verify("--signed-by", f.op.Fingerprint(t))
	out := string(res.Stdout)
	if res.Code != 0 || !strings.Contains(out, "approval    "+minted+".accept (verifies)") || !strings.Contains(out, "1 file is signed by") {
		t.Errorf("exit %d:\n%s%s", res.Code, out, res.Stderr)
	}
	got := signedByJSON(t, f.verify("--signed-by", f.op.Fingerprint(t), "--json"))
	if len(got.Files) != 1 || got.Files[0] != (SignedFile{minted + ".accept", KindApproval, true}) {
		t.Errorf("JSON: %+v", got.Files)
	}
}
