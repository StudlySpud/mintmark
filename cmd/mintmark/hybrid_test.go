package main

import (
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestHybridKeys_64_WholeRepository: issue #64, FR-001. One repository with everything signed by
// real ssh-keygen post-quantum keys, the operator's (policy, .sops.yaml, a seal, an approval) and
// the minter's (a receipt), passes verify, beside an Ed25519 operator still trusted.
func TestHybridKeys_64_WholeRepository(t *testing.T) {
	r := newSealRepo(t)
	t.Setenv("SOPS_AGE_KEY_FILE", r.opAge)
	r.signTrust(t)
	r.Commit("trusted: ed25519 only")

	op, minter := testkit.NewHybridKey(t, "bob"), testkit.NewHybridKey(t, "mint-02")
	signers := append(r.ReadFile(".mintmark/operator_signers"), []byte("bob "+
		`namespaces="mintmark-policy/v1,mintmark-sops/v1,mintmark-seal/v1,mintmark-accept/v1,mintmark-delete/v1,mintmark-seal-minted/v1" `+op.PublicKey+"\n")...)
	r.WriteFile(".mintmark/operator_signers", signers)
	r.WriteFile(".mintmark/allowed_signers", append(r.ReadFile(".mintmark/allowed_signers"), []byte(testkit.AllowedSigner("mint-02", minter.PublicKey)+"\n")...))
	r.Commit("trust the post-quantum keys")

	const sealed, minted = "hosts/app-host-01/.env.sops", "hosts/app-host-01/secrets/myapp/MYAPP_KEY.env.sops"
	wantCode(t, mm(t, "sign", "--repo", r.Dir, "--key", op.Private, "--yes", r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml")), exitOK, "sign")
	testkit.EncryptLines(t, r.Repo, sealed, "SMTP_PASSWORD="+testkit.Canary("smtp"))
	testkit.Encrypt(t, r.Repo, minted, "MYAPP_KEY", testkit.Canary("MYAPP_KEY"))
	testkit.Mint(t, r.Repo, minted, minter.Private, testkit.Fields{MintedFor: "app-host-01", MintedBy: "mint-02"})
	res := mm(t, "seal", "--repo", r.Dir, "--key", op.Private, "--yes", r.Path(sealed))
	wantCode(t, res, exitOK, "seal")
	wantOut(t, res, "seal", "signed by bob", "1 receipt", "1 seal")
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 {
		t.Errorf("verify: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
}
