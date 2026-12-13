package operator

import (
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/approval"
	"github.com/StudlySpud/mintmark/internal/seal"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/sshsig"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

func verifyOp(t *testing.T, signers []sshsig.Signer, manifest, blob []byte, ns string, at time.Time) error {
	t.Helper()
	sig, err := sshsig.ParseSignature(blob)
	if err != nil {
		return err
	}
	_, err = sshsig.VerifyWith(manifest, sig, sshsig.Options{Namespace: ns, KeyTypes: sshsig.OperatorKeyTypes, At: at}, signers)
	return err
}

// TestKit_OperatorFilesAgreeWithProductCode: the test kit's seals, approvals and signer entries,
// built independently of the product packages, parse and verify with them, for a plain and a
// security-key operator key; a sealed dotenv file's hash and names match sopsfile's.
func TestKit_OperatorFilesAgreeWithProductCode(t *testing.T) {
	r := testkit.NewRepo(t)
	_, rcpt := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{rcpt}})
	testkit.EncryptLines(t, r, "hosts/h/.env.sops", "VENDOR_API_TOKEN="+testkit.Canary("a"), "SMTP_PASSWORD="+testkit.Canary("b"))
	testkit.EncryptAs(t, r, "hosts/h/config.yaml", "yaml", []byte("password: "+testkit.Canary("c")+"\n"))

	op := testkit.NewOperatorKey(t)
	sk := testkit.NewSKKey(t, testkit.SKECDSA)
	r.WriteOperatorSigners(testkit.OperatorSigner(op.PublicKey), testkit.OperatorSigner(sk.PublicKey()))
	signers, err := sshsig.ParseOperatorSigners(r.ReadFile(".mintmark/operator_signers"))
	if err != nil {
		t.Fatal(err)
	}

	for _, sign := range []testkit.OpSigner{op.Signer(), sk.Signer(testkit.SKFlagUserPresent)} {
		data := testkit.Seal(t, r, "hosts/h/.env.sops", sign, testkit.SealFields{})
		s, err := seal.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyOp(t, signers, s.Manifest, s.Signature, seal.Namespace, s.SealedAt); err != nil {
			t.Errorf("dotenv seal: %v", err)
		}
		f, err := sopsfile.ParseSealed("hosts/h/.env.sops", r.ReadFile("hosts/h/.env.sops"))
		if err != nil {
			t.Fatal(err)
		}
		if s.ContentSHA256 != f.ContentHash || strings.Join(s.Names, ",") != "SMTP_PASSWORD,VENDOR_API_TOKEN" || s.CheckFormat(true) != nil {
			t.Errorf("seal %+v, file hash %s", s.Fields, f.ContentHash)
		}

		data = testkit.Seal(t, r, "hosts/h/config.yaml", sign, testkit.SealFields{})
		s, err = seal.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		m, err := sopsfile.Metadata("hosts/h/config.yaml", r.ReadFile("hosts/h/config.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if s.ContentSHA256 != m.ContentHash || s.CheckFormat(false) != nil {
			t.Errorf("yaml seal %+v, file hash %s", s.Fields, m.ContentHash)
		}
		if err := verifyOp(t, signers, s.Manifest, s.Signature, seal.Namespace, s.SealedAt); err != nil {
			t.Errorf("yaml seal: %v", err)
		}

		for _, f := range []testkit.ApprovalFields{
			{MintedFor: "app-host-02", Name: "MYAPP_DATA_KEY", FromSHA256: strings.Repeat("a", 64), ToSHA256: strings.Repeat("b", 64)},
			{Path: "hosts/h/.env.sops", FromSHA256: strings.Repeat("a", 64), ToSHA256: strings.Repeat("b", 64)},
		} {
			a, err := approval.Parse(testkit.Approve(t, r, "hosts/h/.env.sops", sign, f))
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyOp(t, signers, a.Manifest, a.Signature, approval.Namespace, a.AcceptedAt); err != nil {
				t.Errorf("approval: %v", err)
			}
		}
	}

	// A seal by a key that is not an operator's, and one in the wrong namespace, do not verify.
	other := testkit.NewOperatorKey(t)
	s, _ := seal.Parse(testkit.Seal(t, r, "hosts/h/.env.sops", other.Signer(), testkit.SealFields{}))
	if verifyOp(t, signers, s.Manifest, s.Signature, seal.Namespace, s.SealedAt) == nil {
		t.Error("a seal by an unknown key verified")
	}
	s, _ = seal.Parse(testkit.Seal(t, r, "hosts/h/.env.sops", op.Signer(), testkit.SealFields{Namespace: testkit.NSAccept}))
	if verifyOp(t, signers, s.Manifest, s.Signature, seal.Namespace, s.SealedAt) == nil {
		t.Error("a seal signed in the approval namespace verified")
	}
}
