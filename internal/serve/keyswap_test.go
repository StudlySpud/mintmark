package serve_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestMint_L5_KeyReplacedAfterStart: phase 6 review L5. The minter checks each receipt signature
// against the public key it loaded at startup, the one its responses name. With the key file
// replaced under a running minter, a mint fails with 500 and no file, and the log says why,
// rather than hand out receipts no verifier would accept.
func TestMint_L5_KeyReplacedAfterStart(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	one := `{"host":"app-host-01","service":"myapp","secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`
	mintOK(t, m, tok, one)

	other, _ := testkit.NewSigningKey(t)
	data, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(other + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	// Both files, so ssh-keygen itself signs happily with the new key.
	if err := os.WriteFile(filepath.Join(f.data, "signing_key"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.data, "signing_key.pub"), pub, 0o644); err != nil {
		t.Fatal(err)
	}
	r := m.Mint(tok, []byte(one))
	if r.Status != 500 || strings.Contains(string(r.Body), "sops") {
		t.Fatalf("mint after the key was replaced: %d %s", r.Status, r.Body)
	}
	m.WaitEvents("mint", 2)
	var found bool
	for _, l := range logLines(t, m, "mint") {
		if c, _ := l["cause"].(string); l["outcome"] == "failed" && strings.Contains(c, "not by the minter's loaded key") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no failed mint line naming the key:\n%s", m.Output())
	}
}
