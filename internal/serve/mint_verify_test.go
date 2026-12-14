package serve_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// writeMinted writes every file and receipt of a 201 body into the fixture's repository.
func (f *fixture) writeMinted(out minted) {
	f.t.Helper()
	for _, fl := range out.Files {
		f.repo.WriteFile(fl.Path, []byte(fl.File))
		f.repo.WriteFile(fl.ReceiptPath, []byte(fl.Receipt))
	}
}

// pinMinter writes the repository's allowed_signers from the minter's own endpoint, as the
// operator does at first setup, and the operator's key for CI.
func (f *fixture) pinMinter(m *testkit.Minter) {
	f.t.Helper()
	var key struct {
		AllowedSigners string `json:"allowed_signers"`
	}
	if err := json.Unmarshal(m.Do("GET", "/v1/signing-key", "", "", nil).Body, &key); err != nil {
		f.t.Fatal(err)
	}
	f.repo.WriteAllowedSigners(key.AllowedSigners)
	f.repo.WriteOperatorSigners(testkit.OperatorSigner(f.op.PublicKey))
}

// TestMint_F14_VerifyPasses: US1 scenario 2. The minted files, written as they came, pass
// mintmark verify.
func TestMint_F14_VerifyPasses(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	f.pinMinter(m)
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	f.writeMinted(mintOK(t, m, tok, twoSecrets))
	if res := testkit.Verify(t, f.repo.Dir); res.Code != 0 {
		t.Fatalf("verify: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
}

// TestMint_F59_VerifyBasePasses: US1 scenario 2, CI mode. On a branch adding minted files to a
// base that holds the trust files, verify --base passes and reports the secrets as added.
func TestMint_F59_VerifyBasePasses(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	f.pinMinter(m)
	f.repo.Commit("trust files")
	f.repo.Branch("add-secrets")
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	f.writeMinted(mintOK(t, m, tok, twoSecrets))
	f.repo.Commit("add secrets")
	res := testkit.Verify(t, f.repo.Dir, "--base", "main")
	if res.Code != 0 {
		t.Fatalf("verify --base: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	for _, name := range []string{"MYAPP_JWT_SECRET", "MYAPP_DB_PASSWORD"} {
		if !strings.Contains(string(res.Stdout), name) {
			t.Errorf("verify --base does not report %s:\n%s", name, res.Stdout)
		}
	}
}
