package ledger

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	h1 = strings.Repeat("a1", 32)
	h2 = strings.Repeat("b2", 32)
	t0 = time.Date(2026, 12, 6, 9, 10, 11, 0, time.UTC)
	t1 = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
)

func sample() *Ledger {
	return &Ledger{
		Entries: []Entry{
			{Kind: KindSealed, Path: "hosts/app-host-02/.env.sops", ContentSHA256: h2, SignedAt: t0, NewestSignedAt: t0, Status: StatusPresent, ChangedAt: t1, How: HowDeployed},
			{Kind: KindMinted, Name: "MYAPP_DATA_KEY", MintedFor: "app-host-01", Service: "myapp", Rotation: "forbidden",
				Path: "hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops", ContentSHA256: h1, SignedAt: t0, NewestSignedAt: t0, Status: StatusPresent, ChangedAt: t1, How: HowApproval},
		},
		AcceptedByHand: []Pending{{Identity: "MYAPP_DATA_KEY", FromSHA256: h1, ToSHA256: h2, AcceptedAt: t1}},
	}
}

// TestLedger_RoundTrip: Marshal sorts by kind then identity, and Parse reads back exactly that.
func TestLedger_RoundTrip(t *testing.T) {
	b := sample().Marshal()
	l, err := Parse(b)
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if l.Entries[0].Kind != KindMinted || l.Minted("MYAPP_DATA_KEY") == nil || l.Sealed("hosts/app-host-02/.env.sops") == nil {
		t.Errorf("entries %+v", l.Entries)
	}
	if string(l.Marshal()) != string(b) {
		t.Errorf("not stable:\n%s\n%s", b, l.Marshal())
	}
	if !strings.Contains(string(b), `"version": 1`) || strings.Contains(string(b), `"name": ""`) {
		t.Errorf("format:\n%s", b)
	}
}

// TestLedger_Strict: every deviation from the format fails the file, without quoting it.
func TestLedger_Strict(t *testing.T) {
	good := string(sample().Marshal())
	for name, bad := range map[string]string{
		"unknown field":      strings.Replace(good, `"version": 1,`, `"version": 1, "x": 2,`, 1),
		"version 2":          strings.Replace(good, `"version": 1`, `"version": 2`, 1),
		"no version":         strings.Replace(good, `"version": 1,`, ``, 1),
		"trailing data":      good + "{}",
		"bad kind":           strings.Replace(good, `"kind": "sealed"`, `"kind": "other"`, 1),
		"bad hash":           strings.Replace(good, h1, strings.ToUpper(h1), 1),
		"bad time":           strings.Replace(good, "2026-12-06T09:10:11Z", "2026-12-06 09:10:11", 1),
		"bad status":         strings.Replace(good, `"status": "present"`, `"status": "gone"`, 1),
		"bad how":            strings.Replace(good, `"how": "approval"`, `"how": "magic"`, 1),
		"bad rotation":       strings.Replace(good, `"rotation": "forbidden"`, `"rotation": "sometimes"`, 1),
		"path with ..":       strings.Replace(good, "hosts/app-host-02/.env.sops", "hosts/../.env.sops", 1),
		"sealed with a name": strings.Replace(good, `"kind": "sealed",`, `"kind": "sealed", "name": "X",`, 1),
		"out of order":       strings.Replace(strings.Replace(good, `"kind": "minted"`, `"kind": "TMP"`, 1), `"kind": "sealed"`, `"kind": "minted"`, 1),
		"no entries":         `{"version":1,"accepted_by_hand":[]}`,
		"bad pending":        strings.Replace(good, `"to_sha256": "`+h2, `"to_sha256": "x`, 1),
		"pending no from":    strings.Replace(good, `"from_sha256": "`+h1+`",`, ``, 1),
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: parsed", name)
		} else if strings.Contains(err.Error(), "app-host-02/.env") && name != "path with .." {
			t.Errorf("%s: the error quotes the file: %v", name, err)
		}
	}
	dup := sample()
	dup.Entries = append(dup.Entries, dup.Entries[0])
	b := string(dup.Marshal())
	if _, err := Parse([]byte(b)); err == nil || !strings.Contains(err.Error(), "two") {
		t.Errorf("duplicate: %v", err)
	}
}

// TestLedger_WriteLoad: written atomically with mode 0600; a missing file is ErrMissing.
func TestLedger_WriteLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ledger.json")
	if _, err := Load(p); !errors.Is(err, ErrMissing) {
		t.Fatalf("missing: %v", err)
	}
	if err := Write(p, sample()); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	l, err := Load(p)
	if err != nil || len(l.Entries) != 2 {
		t.Fatalf("%v %+v", err, l)
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Errorf("left behind: %v", ents)
	}
}

// FuzzParse: no input panics, and whatever parses marshals back to a file that parses the same.
func FuzzParse(f *testing.F) {
	f.Add(sample().Marshal())
	f.Add([]byte(`{"version":1,"entries":[],"accepted_by_hand":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := Parse(b)
		if err != nil {
			return
		}
		again, err := Parse(l.Marshal())
		if err != nil || string(again.Marshal()) != string(l.Marshal()) {
			t.Fatalf("round trip: %v", err)
		}
	})
}

// TestLedger_FR001_Paths: any clean repository path is read back, for an entry and for a hand
// acceptance; any other still fails the file.
func TestLedger_FR001_Paths(t *testing.T) {
	with := func(p string) *Ledger {
		l := sample()
		l.Entries[0].Path = p
		l.AcceptedByHand[0].Identity = p
		return l
	}
	for _, p := range []string{"hosts/a/mail v2.env.sops", " a", "mail(v2).env.sops", "a,b", "~a", "a+b@c", `a\b`, "a<b>&c", "café/日本.env.sops", strings.Repeat("a", 4096)} {
		l, err := Parse(with(p).Marshal())
		if err != nil {
			t.Errorf("%.40q: %v", p, err)
		} else if l.Sealed(p) == nil || l.AcceptedByHand[0].Identity != p {
			t.Errorf("%.40q was not read back as it was", p)
		}
	}
	for _, p := range []string{"", "/a", "a/", "a//b", "a/./b", "a/../b", "a\nb", "a\x7f", strings.Repeat("a", 4097)} {
		if _, err := Parse(with(p).Marshal()); err == nil {
			t.Errorf("%.40q: parsed", p)
		}
	}
}

// TestLedger_FR003_WriteReadsBack: a ledger that could not be read back as asked for never
// replaces the previous one.
func TestLedger_FR003_WriteReadsBack(t *testing.T) {
	big := &Ledger{}
	for i := range 2200 {
		big.Entries = append(big.Entries, Entry{Kind: KindSealed, Path: fmt.Sprintf("%04d", i) + strings.Repeat("a", 4000), ContentSHA256: h1,
			SignedAt: t0, NewestSignedAt: t0, Status: StatusAbsent, ChangedAt: t1, How: HowDeployed})
	}
	pathed := func(p string) *Ledger { l := sample(); l.Entries[0].Path = p; return l }
	pending := sample()
	pending.AcceptedByHand[0].Identity = "a\xffb"
	for name, c := range map[string]struct {
		l    *Ledger
		want string
	}{
		"too large":                     {big, "larger than 8 MiB"},
		"path not UTF-8":                {pathed("a\xffb"), "UTF-8"},
		"path with a control character": {pathed("a\nb"), "control character"},
		"identity not UTF-8":            {pending, "UTF-8"},
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "ledger.json")
			if err := Write(p, sample()); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(p)
			if err := Write(p, c.l); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Write: %.200v", err)
			}
			if after, _ := os.ReadFile(p); string(after) != string(before) {
				t.Error("the previous ledger changed")
			}
			if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
				t.Errorf("left behind: %v", ents)
			}
		})
	}
}
