package verify

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// writeSops writes .sops.yaml and signs it as alice, as the operator does after editing it.
func (f *sealFixture) writeSops(rules ...testkit.Rule) {
	f.t.Helper()
	f.r.WriteSopsYAML(rules...)
	f.signSops(f.op.Signer())
	// The policy records .sops.yaml's hash (F86): stamp and sign it with it, as mintmark sign does.
	if _, err := os.Stat(f.r.Path(".mintmark/policy.yaml")); err == nil {
		f.r.StampPolicy()
		testkit.SignFile(f.t, f.r, ".mintmark/policy.yaml", f.op.Signer(), testkit.NSPolicy)
	}
}

func (f *sealFixture) signSops(s testkit.OpSigner) {
	f.t.Helper()
	testkit.SignFile(f.t, f.r, ".sops.yaml", s, testkit.NSSops)
}

// moreRecipients is host1's rule with one more recipient.
func (f *sealFixture) moreRecipients(t *testing.T) []string {
	t.Helper()
	_, r3 := testkit.NewAgeKey(t, true)
	return append(append([]string{}, f.rcpts...), r3)
}

// TestVerify_US3_1_SopsSignature: scenario 1. With operator keys, .sops.yaml.sig is checked and
// its signer named; missing, invalid or untrusted, check 8 fails naming .sops.yaml.
func TestVerify_US3_1_SopsSignature(t *testing.T) {
	f := newSealFixture(t)
	f.mint("DB_PASSWORD", testkit.Fields{})
	res := f.verify()
	wantPass(t, res)
	if !strings.Contains(string(res.Stdout), ".sops.yaml signed by alice ("+f.op.Fingerprint(t)+")") {
		t.Errorf("signer not named:\n%s", res.Stdout)
	}

	f.remove(".sops.yaml.sig")
	wantFail(t, f.verify(), CheckOperatorSignatures, ".sops.yaml", "missing", "mintmark sign")

	f.signSops(testkit.NewOperatorKey(t).Signer())
	wantFail(t, f.verify(), CheckOperatorSignatures, ".sops.yaml", "mintmark sign")

	f.signSops(f.op.Signer())
	f.r.WriteFile(".sops.yaml", append(f.r.ReadFile(".sops.yaml"), "# edited after signing\n"...))
	wantFail(t, f.verify(), CheckOperatorSignatures, ".sops.yaml")
}

// TestVerify_US3_2_SignedRekeyPasses: scenario 2. A change that edits .sops.yaml, signs it with a
// base operator key and re-keys the files passes; the changed .sops.yaml is used for check 4 and
// the files are listed as re-keyed.
func TestVerify_US3_2_SignedRekeyPasses(t *testing.T) {
	f := newSealFixture(t)
	p := f.mint("DB_PASSWORD", testkit.Fields{})
	f.r.Commit("base")
	f.r.Branch("change")
	f.writeSops(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.moreRecipients(t)})
	testkit.Rekey(t, f.r, p, f.ageKey)
	res := f.verify("--base", "main")
	expectOKBase(t, res)
	if !strings.Contains(string(res.Stdout), "re-keyed") {
		t.Errorf("the file is not listed as re-keyed:\n%s", res.Stdout)
	}
}

// TestVerify_US3_3_UnsignedChangeFails: scenario 3. The same change unsigned, or signed by a key
// the change adds, fails as a trust-file change.
func TestVerify_US3_3_UnsignedChangeFails(t *testing.T) {
	f := newSealFixture(t)
	p := f.mint("DB_PASSWORD", testkit.Fields{})
	f.r.Commit("base")
	f.r.Branch("change")
	f.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.moreRecipients(t)})
	testkit.Rekey(t, f.r, p, f.ageKey)
	wantFail(t, f.verify("--base", "main"), CheckTrustFiles, ".sops.yaml", "trust file changed: needs operator review")

	added := testkit.NewOperatorKey(t)
	f.r.WriteOperatorSigners(aliceEntry(f.op.PublicKey), testkit.OperatorSigner(added.PublicKey))
	f.signSops(added.Signer())
	res := f.verify("--base", "main")
	if res.Code != 1 || !strings.Contains(string(res.Stdout), "FAILED "+CheckTrustFiles) {
		t.Errorf("a .sops.yaml signed by a key the change adds passed:\n%s", res.Stdout)
	}
}

// TestVerify_US3_4_SignerFilesAlwaysFail: scenario 4. Any change to allowed_signers or
// operator_signers fails as a trust-file change.
func TestVerify_US3_4_SignerFilesAlwaysFail(t *testing.T) {
	for _, file := range []string{".mintmark/allowed_signers", ".mintmark/operator_signers"} {
		t.Run(file, func(t *testing.T) {
			f := newSealFixture(t)
			f.mint("DB_PASSWORD", testkit.Fields{})
			f.r.Commit("base")
			f.r.Branch("change")
			f.r.WriteFile(file, append(f.r.ReadFile(file), "# reviewed\n"...))
			wantFail(t, f.verify("--base", "main"), CheckTrustFiles, file, "needs operator review")
		})
	}
}

// TestVerify_US3_5_ResignedOnly: scenario 5. Re-signing .sops.yaml with another trusted key,
// content unchanged, passes.
func TestVerify_US3_5_ResignedOnly(t *testing.T) {
	f := newSealFixture(t)
	bob := testkit.NewOperatorKey(t)
	f.r.WriteOperatorSigners(aliceEntry(f.op.PublicKey), strings.Replace(testkit.OperatorSigner(bob.PublicKey), "operator ", "bob ", 1))
	f.mint("DB_PASSWORD", testkit.Fields{})
	f.r.Commit("base")
	f.r.Branch("change")
	f.signSops(bob.Signer())
	res := f.verify("--base", "main")
	expectOKBase(t, res)
	if !strings.Contains(string(res.Stdout), ".sops.yaml signed by bob") {
		t.Errorf("new signer not named:\n%s", res.Stdout)
	}
}

// TestVerify_US3_6_SealByAddedKey: scenario 6. A seal by a key the same change adds fails, since
// seals are checked against the base's operator keys.
func TestVerify_US3_6_SealByAddedKey(t *testing.T) {
	f := newSealFixture(t)
	p := hand + "mail.env.sops"
	f.handDotenv(p)
	f.seal(p, testkit.SealFields{})
	f.r.Commit("base")
	f.r.Branch("change")
	added := testkit.NewOperatorKey(t)
	f.handDotenv(p)
	testkit.Seal(t, f.r, p, added.Signer(), testkit.SealFields{})
	wantFail(t, f.verify("--base", "main"), CheckSignature, p+".seal", "operator")
}

// TestVerify_US3_F82HintAfterException: after a signed .sops.yaml change, a file not re-keyed
// fails check 4, and the hint compares with the base's .sops.yaml.
func TestVerify_US3_F82HintAfterException(t *testing.T) {
	f := newSealFixture(t)
	p := f.mint("DB_PASSWORD", testkit.Fields{})
	f.r.Commit("base")
	f.r.Branch("change")
	f.writeSops(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.moreRecipients(t)})
	wantFail(t, f.verify("--base", "main"), CheckRecipients, p, "the base's .sops.yaml", "mintmark rekey")
}

// TestVerify_Issue20_SignedTrustChangesListed: issue #20. A passing run lists the trust files
// accepted because a base operator key signed them, in text and JSON; a run that changes none
// lists nothing, and JSON says [] with --base and null without.
func TestVerify_Issue20_SignedTrustChangesListed(t *testing.T) {
	f := newSealFixture(t)
	p := f.mint("DB_PASSWORD", testkit.Fields{})
	f.r.Commit("base")
	f.r.Branch("change")

	res := f.verify("--base", "main")
	expectOKBase(t, res)
	if strings.Contains(string(res.Stdout), "TRUST FILES CHANGED") {
		t.Errorf("listed with no trust file changed:\n%s", res.Stdout)
	}
	if obj := decodeOne(t, f.verify("--base", "main", "--json").Stdout); string(obj["trust_changes"]) != "[]" {
		t.Errorf("trust_changes %s, want []", obj["trust_changes"])
	}
	if obj := decodeOne(t, f.verify("--json").Stdout); string(obj["trust_changes"]) != "null" {
		t.Errorf("without --base: trust_changes %s, want null", obj["trust_changes"])
	}

	f.writeSops(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.moreRecipients(t)})
	testkit.Rekey(t, f.r, p, f.ageKey)
	res = f.verify("--base", "main")
	expectOKBase(t, res)
	if !strings.Contains(string(res.Stdout), "TRUST FILES CHANGED, accepted because an operator key from the base signed them") ||
		!strings.Contains(string(res.Stdout), "history (F59):\n  .sops.yaml\n") {
		t.Errorf("the signed .sops.yaml change is not listed:\n%s", res.Stdout)
	}
	var got []string
	if err := json.Unmarshal(decodeOne(t, f.verify("--base", "main", "--json").Stdout)["trust_changes"], &got); err != nil ||
		strings.Join(got, ",") != ".sops.yaml" {
		t.Errorf("trust_changes %v (%v)", got, err)
	}

	// Review finding: a run that fails before the trust-file check finishes cannot say which
	// trust files were accepted, so trust_changes is null, never [].
	f.r.WriteFile("apps/myapp/.env", []byte("DB_PASSWORD=hunter2\n"))
	if obj := decodeOne(t, f.verify("--base", "main", "--json").Stdout); string(obj["trust_changes"]) != "null" {
		t.Errorf("after an env-plaintext failure: trust_changes %s, want null", obj["trust_changes"])
	}
}
