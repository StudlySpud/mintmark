package render

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestRender_SC005_Performance: a host folder of 80 minted dotenv files renders in under 15 s,
// verify, decrypt and write included. The time is logged.
func TestRender_SC005_Performance(t *testing.T) {
	if testing.Short() {
		t.Skip("performance test")
	}
	const files, limit = 80, 15 * time.Second
	r := testkit.NewRepo(t)
	h := testkit.NewHostKeys(t)
	op := testkit.NewOperatorKey(t)
	key, pub := testkit.NewSigningKey(t)
	r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{h.Recipient}})
	r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", pub))
	r.WriteOperatorSigners(testkit.OperatorSigner(op.PublicKey))
	testkit.SignFile(t, r, ".sops.yaml", op.Signer(), testkit.NSSops)
	h.Pin([]string{testkit.AllowedSigner("mint-01", pub)}, []string{testkit.OperatorSigner(op.PublicKey)})
	for i := range files {
		name := fmt.Sprintf("SVC%02d_TOKEN", i)
		p := fmt.Sprintf("hosts/app-host-01/secrets/svc%02d/%s.env.sops", i, name)
		testkit.Encrypt(t, r, p, name, testkit.Canary(name))
		testkit.Mint(t, r, p, key, testkit.Fields{Name: name, Service: fmt.Sprintf("svc%02d", i), MintedFor: "app-host-01", Rotation: "allowed"})
	}
	t.Setenv("SOPS_AGE_KEY_FILE", h.AgeKeyFile)
	out := filepath.Join(t.TempDir(), "app.env")
	start := time.Now()
	res := Render(context.Background(), Options{Repo: r.Dir, Dir: "hosts/app-host-01", Out: out,
		AllowedSigners: h.AllowedSigners, OperatorSigners: h.OperatorSigners, Ledger: h.Ledger,
		LockTimeout: DefaultLockTimeout, InitLedger: true})
	took := time.Since(start)
	if res.Failure != nil || len(res.Files) != files {
		t.Fatalf("render: %s %+v, %d files", res.Result, res.Failure, len(res.Files))
	}
	t.Logf("rendered %d dotenv files in %v (limit %v)", files, took.Round(time.Millisecond), limit)
	if took > limit {
		t.Errorf("render took %v, over %v", took, limit)
	}
}
