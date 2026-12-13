package verify

import (
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// sealFixture is a fixture with an operator key trusted in .mintmark/operator_signers under
// the name alice.
type sealFixture struct {
	*fixture
	op testkit.OperatorKey
}

const hand = "hosts/app-host-01/hand/"

func newSealFixture(t testing.TB) *sealFixture {
	t.Helper()
	f := &sealFixture{fixture: newFixture(t), op: testkit.NewOperatorKey(t)}
	f.r.WriteOperatorSigners(aliceEntry(f.op.PublicKey))
	f.signSops(f.op.Signer())
	return f
}

// aliceEntry is the operator signers entry for pub, named alice.
func aliceEntry(pub string) string {
	return strings.Replace(testkit.OperatorSigner(pub), "operator ", "alice ", 1)
}

// seal seals the file at p with the operator key as alice.
func (f *sealFixture) seal(p string, fields testkit.SealFields) {
	f.t.Helper()
	if fields.SealedBy == "" {
		fields.SealedBy = "alice"
	}
	testkit.Seal(f.t, f.r, p, f.op.Signer(), fields)
}

// handDotenv writes a hand-written dotenv file with two variables.
func (f *sealFixture) handDotenv(p string) {
	f.t.Helper()
	testkit.EncryptLines(f.t, f.r, p, "SMTP_PASSWORD="+testkit.Canary("smtp"), "VENDOR_API_TOKEN="+testkit.Canary("vendor"))
}

// wantFail asserts verify fails (exit 1) on check for path, and its output holds every string.
func wantFail(t *testing.T, res testkit.Result, check, path string, contains ...string) {
	t.Helper()
	if res.Code != 1 {
		t.Fatalf("exit %d, want 1:\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	out := string(res.Stdout)
	if !strings.Contains(out, "FAILED "+check+": "+path) {
		t.Fatalf("want FAILED %s: %s, got:\n%s", check, path, out)
	}
	for _, c := range contains {
		if !strings.Contains(out, c) {
			t.Errorf("output does not contain %q:\n%s", c, out)
		}
	}
}

func wantPass(t *testing.T, res testkit.Result) {
	t.Helper()
	if res.Code != 0 {
		t.Fatalf("exit %d, want 0:\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
}

// TestVerify_US2_SealedDotenvPasses: scenario 1, with a minted file beside it: a sealed
// hand-written dotenv file passes and is counted.
func TestVerify_US2_SealedDotenvPasses(t *testing.T) {
	f := newSealFixture(t)
	f.mint("DB_PASSWORD", testkit.Fields{})
	f.handDotenv(hand + "mail.env.sops")
	f.seal(hand+"mail.env.sops", testkit.SealFields{})
	res := f.verify()
	wantPass(t, res)
	if !strings.Contains(string(res.Stdout), "1 receipt, 1 seal") {
		t.Errorf("seal not counted:\n%s", res.Stdout)
	}
}

// TestVerify_US2_EncryptedCommentsAccepted: a sealed dotenv file may hold comment lines sops
// encrypted (research R9); they are content, not variables.
func TestVerify_US2_EncryptedCommentsAccepted(t *testing.T) {
	f := newSealFixture(t)
	p := hand + "mail.env.sops"
	testkit.EncryptAs(t, f.r, p, "dotenv", []byte("# mail relay\nSMTP_PASSWORD="+testkit.Canary("smtp")+"\n"))
	if !strings.Contains(string(f.r.ReadFile(p)), "#ENC[") {
		t.Fatalf("sops did not encrypt the comment:\n%s", f.r.ReadFile(p))
	}
	f.seal(p, testkit.SealFields{})
	wantPass(t, f.verify())
}

// TestVerify_US2_RekeyedDotenvStillPasses: scenario 2: re-keying changes only recipient lines,
// which a dotenv content hash leaves out (F65, F72).
func TestVerify_US2_RekeyedDotenvStillPasses(t *testing.T) {
	f := newSealFixture(t)
	p := hand + "mail.env.sops"
	f.handDotenv(p)
	f.seal(p, testkit.SealFields{})
	_, r3 := testkit.NewAgeKey(t, true)
	f.writeSops(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: append(append([]string{}, f.rcpts...), r3)})
	testkit.Rekey(t, f.r, p, f.ageKey)
	wantPass(t, f.verify())
}

// TestVerify_US2_OtherFormats: scenario 3: sealed YAML and JSON files pass; re-keyed, they fail
// on the content hash until sealed again (F72).
func TestVerify_US2_OtherFormats(t *testing.T) {
	for format, body := range map[string]string{
		"yaml": "smtp_password: " + testkit.Canary("smtp") + "\n",
		"json": `{"smtp_password": "` + testkit.Canary("smtp") + `"}` + "\n",
	} {
		t.Run(format, func(t *testing.T) {
			f := newSealFixture(t)
			p := hand + "config." + format
			testkit.EncryptAs(t, f.r, p, format, []byte(body))
			f.seal(p, testkit.SealFields{})
			wantPass(t, f.verify())

			_, r3 := testkit.NewAgeKey(t, true)
			f.writeSops(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: append(append([]string{}, f.rcpts...), r3)})
			testkit.Rekey(t, f.r, p, f.ageKey)
			wantFail(t, f.verify(), CheckContentHash, p, "seal", "mintmark seal")

			f.seal(p, testkit.SealFields{})
			wantPass(t, f.verify())
		})
	}
}

// TestVerify_US2_NeitherReceiptNorSeal: scenario 4: a SOPS file of any format and name with no
// receipt and no seal fails pairing, naming it and saying what to do.
func TestVerify_US2_NeitherReceiptNorSeal(t *testing.T) {
	for name, write := range map[string]func(f *sealFixture, p string){
		"app.env.sops": func(f *sealFixture, p string) { f.handDotenv(p) },
		"config.yaml": func(f *sealFixture, p string) {
			testkit.EncryptAs(t, f.r, p, "yaml", []byte("k: "+testkit.Canary("k")+"\n"))
		},
		"config.json": func(f *sealFixture, p string) {
			testkit.EncryptAs(t, f.r, p, "json", []byte(`{"k": "`+testkit.Canary("k")+`"}`+"\n"))
		},
		"blob.bin": func(f *sealFixture, p string) {
			testkit.EncryptAs(t, f.r, p, "binary", []byte(testkit.Canary("k")+"\n"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSealFixture(t)
			write(f, hand+name)
			wantFail(t, f.verify(), CheckPairing, hand+name, "neither a receipt nor a seal", "mintmark seal")
		})
	}
}

// TestVerify_US2_ChangedAfterSealing: scenario 5: a changed value fails on the content hash, and
// a seal whose names differ from the file's fails on names.
func TestVerify_US2_ChangedAfterSealing(t *testing.T) {
	f := newSealFixture(t)
	p := hand + "mail.env.sops"
	f.handDotenv(p)
	f.seal(p, testkit.SealFields{})
	testkit.EncryptLines(t, f.r, p, "SMTP_PASSWORD="+testkit.Canary("smtp2"), "VENDOR_API_TOKEN="+testkit.Canary("vendor"))
	wantFail(t, f.verify(), CheckContentHash, p, "changed after it was sealed")

	f.handDotenv(p)
	f.seal(p, testkit.SealFields{Names: []string{"SMTP_PASSWORD"}})
	wantFail(t, f.verify(), CheckNames, p, "VENDOR_API_TOKEN")
}

// TestVerify_US2_SealSignatures: scenario 6 and F85: a seal signed by the minter's key, by an
// unknown key or under another namespace fails; so does a sealed_by that is not a principal of
// the signing key's entry, naming both.
func TestVerify_US2_SealSignatures(t *testing.T) {
	f := newSealFixture(t)
	p := hand + "mail.env.sops"
	f.handDotenv(p)
	stranger := testkit.NewOperatorKey(t)
	minter := func(t testing.TB, m []byte, ns string) []byte { return testkit.Sign(t, f.key, m, ns, "") }
	for name, c := range map[string]struct {
		sign testkit.OpSigner
		ns   string
		by   string
		say  []string
	}{
		"minter key":         {minter, "", "alice", nil},
		"unknown key":        {stranger.Signer(), "", "alice", nil},
		"wrong namespace":    {f.op.Signer(), testkit.NSAccept, "alice", nil},
		"receipt namespace":  {f.op.Signer(), "mintmark/v1", "alice", nil},
		"sealed_by mismatch": {f.op.Signer(), "", "bob", []string{"bob", "alice"}},
	} {
		testkit.Seal(t, f.r, p, c.sign, testkit.SealFields{Namespace: c.ns, SealedBy: c.by})
		res := f.verify()
		wantFail(t, res, CheckSignature, p+".seal", c.say...)
		if t.Failed() {
			t.Fatalf("case %s", name)
		}
	}
}

// TestVerify_US2_SealParsedStrictly: a seal outside its grammar, or one whose names field does
// not fit the file's format, fails the seal check.
func TestVerify_US2_SealParsedStrictly(t *testing.T) {
	f := newSealFixture(t)
	p := hand + "mail.env.sops"
	f.handDotenv(p)
	f.seal(p, testkit.SealFields{Rewrite: func(m []byte) []byte { return append(m, "extra: x\n"...) }})
	wantFail(t, f.verify(), CheckSeal, p+".seal", "extra")

	f.seal(p, testkit.SealFields{NoNames: true})
	wantFail(t, f.verify(), CheckSeal, p+".seal", "names")

	y := hand + "config.yaml"
	testkit.EncryptAs(t, f.r, y, "yaml", []byte("k: "+testkit.Canary("k")+"\n"))
	f.handDotenv(p)
	f.seal(p, testkit.SealFields{})
	f.seal(y, testkit.SealFields{Names: []string{"K"}})
	wantFail(t, f.verify(), CheckSeal, y+".seal", "names")
}

// TestVerify_US2_PairingRules: a file with both a receipt and a seal, a seal with no file
// beside it, and a receipt beside a file that is not dotenv each fail pairing.
func TestVerify_US2_PairingRules(t *testing.T) {
	f := newSealFixture(t)
	p := f.mint("DB_PASSWORD", testkit.Fields{})
	f.seal(p, testkit.SealFields{})
	wantFail(t, f.verify(), CheckPairing, p, "both a receipt and a seal")
	f.remove(p + ".seal")

	f.r.WriteFile(hand+"gone.env.sops.seal", []byte("x\n"))
	wantFail(t, f.verify(), CheckPairing, hand+"gone.env.sops.seal", "no SOPS")
	f.remove(hand + "gone.env.sops.seal")

	y := hand + "config.yaml"
	testkit.EncryptAs(t, f.r, y, "yaml", []byte("k: "+testkit.Canary("k")+"\n"))
	testkit.Mint(t, f.r, y, f.key, testkit.Fields{})
	wantFail(t, f.verify(), CheckPairing, y, "seal")
}

// TestVerify_US2_SealedRecipients: check 4 applies to sealed files of every format, read from
// the format's SOPS metadata for non-dotenv files.
func TestVerify_US2_SealedRecipients(t *testing.T) {
	f := newSealFixture(t)
	y := hand + "config.yaml"
	testkit.EncryptAs(t, f.r, y, "yaml", []byte("k: "+testkit.Canary("k")+"\n"))
	f.seal(y, testkit.SealFields{})
	_, r3 := testkit.NewAgeKey(t, true)
	f.writeSops(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{f.rcpts[0], r3}})
	wantFail(t, f.verify(), CheckRecipients, y, "missing", "extra")
}

// TestVerify_US2_SealedDuplicates: check 9 covers sealed dotenv files: a name on a minted file
// and a sealed one of the same host fails.
func TestVerify_US2_SealedDuplicates(t *testing.T) {
	f := newSealFixture(t)
	f.mint("SMTP_PASSWORD", testkit.Fields{})
	p := hand + "mail.env.sops"
	f.handDotenv(p)
	f.seal(p, testkit.SealFields{})
	res := f.verify()
	if res.Code != 1 || !strings.Contains(string(res.Stdout), "FAILED "+CheckDuplicates) || !strings.Contains(string(res.Stdout), "SMTP_PASSWORD") {
		t.Fatalf("want a duplicates failure naming SMTP_PASSWORD:\n%s", res.Stdout)
	}
}

// TestVerify_Walk_UnknownOperatorKeyNamesFile: found walking the quickstart: a seal, policy or
// .sops.yaml signed by a key missing from the operator signers names that file, not the minter's
// allowed_signers (SC-007).
func TestVerify_Walk_UnknownOperatorKeyNamesFile(t *testing.T) {
	f := newSealFixture(t)
	p := hand + "mail.env.sops"
	f.handDotenv(p)
	testkit.Seal(t, f.r, p, testkit.NewOperatorKey(t).Signer(), testkit.SealFields{SealedBy: "alice"})
	res := f.verify()
	wantFail(t, res, CheckSignature, p+".seal", "is not in the operator signers")
	if strings.Contains(string(res.Stdout), "allowed_signers") {
		t.Errorf("names the minter's file:\n%s", res.Stdout)
	}

	f.handDotenv(p)
	f.seal(p, testkit.SealFields{})
	f.signSops(testkit.NewOperatorKey(t).Signer())
	wantFail(t, f.verify(), CheckOperatorSignatures, ".sops.yaml", "is not in the operator signers")
}
