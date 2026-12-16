package render

import (
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/ledger"
	"github.com/StudlySpud/mintmark/internal/verify"
)

// TestDropUnused_Scope: a render of one service keeps an acceptance for another service's
// minted secret, even when a sealed file it renders defines the same name (final review); the
// render of that secret's own service drops it; a sealed file that brings the accepted content
// keeps it (the forbidden-name rule's acceptance).
func TestDropUnused_Scope(t *testing.T) {
	const dir = "hosts/app-host-01"
	at := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	mk := func() *ledger.Ledger {
		return &ledger.Ledger{
			Entries: []ledger.Entry{{Kind: ledger.KindMinted, Name: "DB_URL", MintedFor: "app-host-01", Service: "alpha",
				Path: dir + "/secrets/alpha/DB_URL.env.sops", ContentSHA256: "aa", Status: ledger.StatusPresent}},
			AcceptedByHand: []ledger.Pending{{Identity: "DB_URL", FromSHA256: "aa", ToSHA256: "bb", AcceptedAt: at}},
		}
	}
	sealed := func(content string) verify.HostSecret {
		return verify.HostSecret{Kind: verify.KindSealedSecret, Dotenv: true, Path: dir + "/extra/beta.env.sops",
			ContentSHA256: content, Variables: []string{"DB_URL"}}
	}
	minted := verify.HostSecret{Kind: verify.KindMintedSecret, Dotenv: true, Path: dir + "/secrets/alpha/DB_URL.env.sops",
		Name: "DB_URL", MintedFor: "app-host-01", Service: "alpha", ContentSHA256: "aa", Variables: []string{"DB_URL"}}
	beta := Options{Dir: dir, Service: "beta", Include: []string{dir + "/extra/beta.env.sops"}}

	l := mk()
	if d := dropUnused(l, mk(), []verify.HostSecret{sealed("cc")}, beta); len(d) != 0 || len(l.AcceptedByHand) != 1 {
		t.Errorf("another service's render dropped %+v", d)
	}
	l = mk()
	if d := dropUnused(l, mk(), []verify.HostSecret{sealed("bb")}, beta); len(d) != 0 || len(l.AcceptedByHand) != 1 {
		t.Errorf("a sealed file bringing the accepted content: dropped %+v", d)
	}
	l = mk()
	if d := dropUnused(l, mk(), []verify.HostSecret{minted}, Options{Dir: dir, Service: "alpha"}); len(d) != 1 || len(l.AcceptedByHand) != 0 {
		t.Errorf("its own service's render: dropped %+v, left %+v", d, l.AcceptedByHand)
	}
}
