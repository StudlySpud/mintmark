package seal

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/receipt"
)

const rhash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const mintedManifest = "mintmark-seal-minted/v1\n" +
	"content_sha256: " + hash + "\n" +
	"name: MYAPP_DATA_KEY\n" +
	"service: myapp\n" +
	"minted_for: app-host-01\n" +
	"rotation: forbidden\n" +
	"minted_by: mint-01\n" +
	"minted_at: 2026-12-03T04:05:06Z\n" +
	"receipt_sha256: " + rhash + "\n" +
	"sealed_by: alice\n" +
	"sealed_at: 2026-12-06T09:10:11Z\n"

// TestParseMinted_R11_Format: the contract's fields parse, emit back byte for byte, and stand for
// the receipt's fields.
func TestParseMinted_R11_Format(t *testing.T) {
	data := withSig(t, []byte(mintedManifest))
	if !IsMinted(data) || IsMinted(withSig(t, []byte(dotenvManifest))) {
		t.Fatal("IsMinted does not tell the two seals apart")
	}
	m, err := ParseMinted(data)
	if err != nil {
		t.Fatal(err)
	}
	want := MintedFields{ContentSHA256: hash, Name: "MYAPP_DATA_KEY", Service: "myapp", MintedFor: "app-host-01",
		Rotation: "forbidden", MintedBy: "mint-01", MintedAt: time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC),
		ReceiptSHA256: rhash, SealedBy: "alice", SealedAt: time.Date(2026, 12, 6, 9, 10, 11, 0, time.UTC)}
	if !SameRecord(m, &Minted{MintedFields: want}) || m.SealedBy != "alice" {
		t.Errorf("fields %+v", m.MintedFields)
	}
	if got := EmitMinted(m.MintedFields); string(got) != mintedManifest || !bytes.Equal(m.Manifest, got) {
		t.Errorf("EmitMinted:\n%s", got)
	}
	if r := m.Receipt(); r.Name != "MYAPP_DATA_KEY" || r.Rotation != receipt.RotationForbidden || r.MintedFor != "app-host-01" ||
		!r.MintedAt.Equal(want.MintedAt) || r.ContentSHA256 != hash {
		t.Errorf("Receipt %+v", r)
	}
	if got := string(ForSignerMinted(m, "bob")); got != strings.Replace(mintedManifest, "sealed_by: alice", "sealed_by: bob", 1) {
		t.Errorf("ForSignerMinted:\n%s", got)
	}
	other := *m
	other.SealedBy = "bob"
	if !SameRecord(m, &other) {
		t.Error("a re-signed seal is not the same record")
	}
	other.Rotation = "allowed"
	if SameRecord(m, &other) {
		t.Error("another rotation is the same record")
	}
	if _, err := Parse(data); err == nil {
		t.Error("a minted-file seal parses as a seal of a hand-written file")
	}
	if _, err := ParseMinted(withSig(t, []byte(dotenvManifest))); err == nil {
		t.Error("a seal of a hand-written file parses as a minted-file seal")
	}
}

// TestParseMinted_R11_Strict: every field is required, in order, under its rule.
func TestParseMinted_R11_Strict(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"no rotation", "rotation: forbidden\n", ""},
		{"bad rotation", "rotation: forbidden", "rotation: never"},
		{"bad name", "name: MYAPP_DATA_KEY", "name: myapp_data_key"},
		{"bad receipt hash", "receipt_sha256: " + rhash, "receipt_sha256: " + strings.ToUpper(rhash)},
		{"no receipt hash", "receipt_sha256: " + rhash + "\n", ""},
		{"out of order", "service: myapp\nminted_for: app-host-01\n", "minted_for: app-host-01\nservice: myapp\n"},
		{"unknown field", "sealed_by: alice\n", "sealed_by: alice\ncomment: x\n"},
		{"bad time", "minted_at: 2026-12-03T04:05:06Z", "minted_at: 2026-12-03 04:05:06"},
		{"names field", "sealed_by: alice\n", "names: MYAPP_DATA_KEY\nsealed_by: alice\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := strings.Replace(mintedManifest, tc.from, tc.to, 1)
			if m == mintedManifest {
				t.Fatal("case changes nothing")
			}
			if _, err := ParseMinted(withSig(t, []byte(m))); err == nil {
				t.Errorf("accepted:\n%s", m)
			}
		})
	}
}

func FuzzParseMinted(f *testing.F) {
	f.Add([]byte(mintedManifest + "\n-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"))
	f.Add([]byte(mintedManifest))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ParseMinted(data)
		if err != nil {
			return
		}
		if !bytes.Equal(EmitMinted(m.MintedFields), m.Manifest) {
			t.Errorf("parsed fields do not emit the signed manifest:\n%q", data)
		}
	})
}
