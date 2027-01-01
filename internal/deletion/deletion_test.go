package deletion

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

var (
	armorOnce sync.Once
	armor     []byte
)

func signature(t *testing.T) []byte {
	t.Helper()
	armorOnce.Do(func() {
		k := testkit.NewOperatorKey(t)
		armor = testkit.Sign(t, k.Private, []byte("x"), Namespace, "")
	})
	return armor
}

func withSig(t *testing.T, m string) []byte {
	t.Helper()
	return append(append([]byte(m), '\n'), signature(t)...)
}

const hash = "9f2c4b1a7e6d5c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1de41a"

const good = "mintmark-delete/v1\nminted_for: app-host-02\nname: MYAPP_DATA_KEY\nservice: myapp\n" +
	"deleted_sha256: " + hash + "\nreason: service retired\naccepted_by: alice\naccepted_at: 2026-12-06T09:10:11Z\n"

// TestParse_R10_Format: the contract's layout parses into its fields; Emit gives back the same
// manifest; the path derives from minted_for and name.
func TestParse_R10_Format(t *testing.T) {
	a, err := Parse(withSig(t, good))
	if err != nil {
		t.Fatal(err)
	}
	want := Fields{MintedFor: "app-host-02", Name: "MYAPP_DATA_KEY", Service: "myapp", DeletedSHA256: hash,
		Reason: "service retired", AcceptedBy: "alice", AcceptedAt: time.Date(2026, 12, 6, 9, 10, 11, 0, time.UTC)}
	if a.Fields != want {
		t.Fatalf("fields %+v", a.Fields)
	}
	if got := Emit(a.Fields); !bytes.Equal(got, []byte(good)) || !bytes.Equal(a.Manifest, []byte(good)) {
		t.Fatalf("emit:\n%s", got)
	}
	if p := PathFor("app-host-02", "MYAPP_DATA_KEY"); p != ".mintmark/deleted/app-host-02/MYAPP_DATA_KEY.delete" || !a.CheckPath(p) || !IsPath(p) {
		t.Fatalf("path %s", p)
	}
	for _, p := range []string{".mintmark/deleted/app-host-01/MYAPP_DATA_KEY.delete", ".mintmark/deleted/app-host-02/OTHER.delete",
		"hosts/app-host-02/MYAPP_DATA_KEY.delete", ".mintmark/deleted/app-host-02/./MYAPP_DATA_KEY.delete"} {
		if a.CheckPath(p) {
			t.Errorf("%s accepted as its path", p)
		}
	}
}

// TestParse_R10_Strict: anything outside the contract fails.
func TestParse_R10_Strict(t *testing.T) {
	for name, m := range map[string]string{
		"approval version":  strings.Replace(good, "mintmark-delete/v1", "mintmark-accept/v1", 1),
		"no service":        strings.Replace(good, "service: myapp\n", "", 1),
		"bad hash":          strings.Replace(good, hash, "xyz", 1),
		"bad host":          strings.Replace(good, "app-host-02", "App Host", 1),
		"bad name":          strings.Replace(good, "MYAPP_DATA_KEY", "myapp-data", 1),
		"unknown field":     strings.Replace(good, "reason:", "extra: 1\nreason:", 1),
		"out of order":      strings.Replace(strings.Replace(good, "service: myapp\n", "", 1), "accepted_by", "service: myapp\naccepted_by", 1),
		"bad time":          strings.Replace(good, "2026-12-06T09:10:11Z", "yesterday", 1),
		"carriage return":   strings.Replace(good, "\n", "\r\n", 1),
		"duplicate service": strings.Replace(good, "service: myapp\n", "service: myapp\nservice: myapp\n", 1),
	} {
		if _, err := Parse(withSig(t, m)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := Parse([]byte(good)); err == nil {
		t.Error("no signature: parsed")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(good))
	f.Add([]byte(good + "\n-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := Parse(data)
		if err != nil {
			return
		}
		if !bytes.Equal(Emit(a.Fields), a.Manifest) {
			t.Fatalf("a parsed manifest does not round-trip")
		}
	})
}

// TestMaxSize_64_HybridSignatureFits: the largest deletion approval the grammar allows, signed by a
// real ssh-keygen with a post-quantum key (issue #64), is within MaxSize and parses.
func TestMaxSize_64_HybridSignatureFits(t *testing.T) {
	label := strings.Repeat("h", 63)
	m := []byte("mintmark-delete/v1\nminted_for: " + label + "\nname: " + strings.Repeat("N", 64) + "\nservice: " + label + "\ndeleted_sha256: " + hash +
		"\nreason: " + strings.Repeat("\U0001F511", 200) + "\naccepted_by: " + label + "\naccepted_at: 2026-12-06T09:10:11Z\n")
	data := append(append(m, '\n'), testkit.Sign(t, testkit.NewHybridKey(t, label).Private, m, Namespace, "")...)
	if _, err := Parse(data); err != nil {
		t.Errorf("the largest deletion approval, %d bytes: %v", len(data), err)
	}
	t.Logf("the largest: %d of %d bytes", len(data), MaxSize)
}
