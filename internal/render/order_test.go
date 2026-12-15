package render

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/StudlySpud/mintmark/internal/ledger"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestRender_Rereview5_L2_Order: the ledger is written before the .env, so when the .env write
// fails after every check passed, the ledger already records the render, the previous .env is
// untouched, and the failure says so.
func TestRender_Rereview5_L2_Order(t *testing.T) {
	r := testkit.NewRepo(t)
	h := testkit.NewHostKeys(t)
	op := testkit.NewOperatorKey(t)
	key, pub := testkit.NewSigningKey(t)
	r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{h.Recipient}})
	r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", pub))
	r.WriteOperatorSigners(testkit.OperatorSigner(op.PublicKey))
	testkit.SignFile(t, r, ".sops.yaml", op.Signer(), testkit.NSSops)
	h.Pin([]string{testkit.AllowedSigner("mint-01", pub)}, []string{testkit.OperatorSigner(op.PublicKey)})
	p := "hosts/app-host-01/secrets/myapp/MYAPP_TOKEN.env.sops"
	testkit.Encrypt(t, r, p, "MYAPP_TOKEN", testkit.Canary("order"))
	testkit.Mint(t, r, p, key, testkit.Fields{Name: "MYAPP_TOKEN", Service: "myapp", MintedFor: "app-host-01", Rotation: "allowed"})
	t.Setenv("SOPS_AGE_KEY_FILE", h.AgeKeyFile)
	out := filepath.Join(t.TempDir(), "app.env")
	os.WriteFile(out, []byte("OLD=1\n"), 0o600)

	writeEnvFn = func(string, []byte) error { return errors.New("disk full") }
	defer func() { writeEnvFn = writeEnv }()
	res := Render(context.Background(), Options{Repo: r.Dir, Dir: "hosts/app-host-01", Out: out,
		AllowedSigners: h.AllowedSigners, OperatorSigners: h.OperatorSigners, Ledger: h.Ledger,
		LockTimeout: DefaultLockTimeout, InitLedger: true})
	if res.Code != ExitCannotRun || res.Failure == nil || res.Failure.Check != "out" {
		t.Fatalf("result %s %+v", res.Result, res.Failure)
	}
	l, err := ledger.Load(h.Ledger)
	if err != nil || len(l.Entries) != 1 {
		t.Fatalf("the ledger was not written before the .env: %v", err)
	}
	if b, _ := os.ReadFile(out); string(b) != "OLD=1\n" {
		t.Fatal("the previous .env changed")
	}
}
