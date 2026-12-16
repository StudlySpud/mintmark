package client

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestHolders_Issue41 finds the receipts with a host and name anywhere in the checkout, skips
// ones that do not parse, other hosts' and other names', and reads 1,000 receipts in under a
// second (contract ledger-and-mint.md).
func TestHolders_Issue41(t *testing.T) {
	r := testkit.NewRepo(t)
	key, _ := testkit.NewSigningKey(t)
	p := "hosts/app-host-02/secrets/other/MYAPP_DATA_KEY.env.sops"
	r.WriteFile(p, []byte("not encrypted: Holders reads only receipts\n"))
	rc := testkit.Mint(t, r, p, key, testkit.Fields{Name: "MYAPP_DATA_KEY", MintedFor: "app-host-01", Service: "myapp"})
	r.WriteFile("hosts/app-host-01/secrets/myapp/broken.env.sops.mint", []byte("mintmark/v1\nname: MYAPP_DATA_KEY\n"))
	r.WriteFile("hosts/app-host-01/secrets/myapp/notes.txt", []byte("MYAPP_DATA_KEY\n"))

	got, err := Holders(r.Dir, "app-host-01", []string{"MYAPP_DATA_KEY", "MYAPP_OTHER"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != (Holder{Name: "MYAPP_DATA_KEY", Path: p}) {
		t.Fatalf("got %+v", got)
	}
	for _, c := range []struct{ host, name string }{{"app-host-02", "MYAPP_DATA_KEY"}, {"app-host-01", "MYAPP_OTHER"}} {
		if got, _ := Holders(r.Dir, c.host, []string{c.name}); len(got) != 0 {
			t.Errorf("%s %s: got %+v", c.host, c.name, got)
		}
	}

	// A minted-file seal keeps its receipt's identity (it replaces the receipt).
	q := "hosts/app-host-03/secrets/myapp/MYAPP_SEALED_KEY.env.sops"
	r.WriteFile(q, []byte("not encrypted\n"))
	testkit.Mint(t, r, q, key, testkit.Fields{Name: "MYAPP_SEALED_KEY", MintedFor: "app-host-01", Service: "myapp"})
	op := testkit.NewOperatorKey(t)
	testkit.SealMinted(t, r, q, op.Signer(), testkit.MintedSealFields{})
	if got, err := Holders(r.Dir, "app-host-01", []string{"MYAPP_SEALED_KEY"}); err != nil || len(got) != 1 || got[0].Path != q {
		t.Fatalf("minted-file seal: %+v, %v", got, err)
	}

	// 1,000 receipts: copies of the real one under other names (Holders parses, it does not
	// check signatures).
	for i := range 1000 {
		n := fmt.Sprintf("MYAPP_KEY_%04d", i)
		r.WriteFile(fmt.Sprintf("hosts/app-host-01/secrets/s%02d/%s.env.sops.mint", i%50, n),
			[]byte(strings.Replace(string(rc), "name: MYAPP_DATA_KEY\n", "name: "+n+"\n", 1)))
	}
	start := time.Now()
	got, err = Holders(r.Dir, "app-host-01", []string{"MYAPP_KEY_0999"})
	if took := time.Since(start); err != nil || len(got) != 1 || took > time.Second {
		t.Fatalf("1,000 receipts: %+v, %v, took %v", got, err, took)
	}
}
