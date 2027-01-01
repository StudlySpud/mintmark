package approval

import (
	"bytes"
	"errors"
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

func withSig(t *testing.T, manifest string) []byte {
	t.Helper()
	return append(append([]byte(manifest), '\n'), signature(t)...)
}

const (
	from = "9f2c4b1a7e6d5c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1de41a"
	to   = "77ab3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f0c19"
)

const common = "from_sha256: " + from + "\n" +
	"to_sha256: " + to + "\n" +
	"reason: suspected leak; data re-encrypted with the new key first\n" +
	"accepted_by: alice\n" +
	"accepted_at: 2026-12-06T09:10:11Z\n"

const minted = "mintmark-accept/v1\nminted_for: app-host-02\nname: MYAPP_DATA_KEY\n" + common
const sealed = "mintmark-accept/v1\npath: hosts/app-host-02/.env.sops\n" + common

// TestParse_F83_BothIdentityForms: the contract's example and the sealed-file form parse into
// their fields.
func TestParse_F83_BothIdentityForms(t *testing.T) {
	a, err := Parse(withSig(t, minted))
	if err != nil {
		t.Fatal(err)
	}
	want := Fields{
		MintedFor: "app-host-02", Name: "MYAPP_DATA_KEY", FromSHA256: from, ToSHA256: to,
		Reason:     "suspected leak; data re-encrypted with the new key first",
		AcceptedBy: "alice",
		AcceptedAt: time.Date(2026, 12, 6, 9, 10, 11, 0, time.UTC),
	}
	if a.Fields != want {
		t.Errorf("Fields = %+v\nwant %+v", a.Fields, want)
	}
	if string(a.Manifest) != minted || len(a.Signature) == 0 || a.Sealed() {
		t.Errorf("Manifest %q, signature %d bytes, sealed %v", a.Manifest, len(a.Signature), a.Sealed())
	}

	s, err := Parse(withSig(t, sealed))
	if err != nil {
		t.Fatal(err)
	}
	if s.Path != "hosts/app-host-02/.env.sops" || s.MintedFor != "" || s.Name != "" || !s.Sealed() {
		t.Errorf("sealed form: %+v", s.Fields)
	}
}

// TestParse_F83_FieldRules: every rule of the contract fails its counterexamples.
func TestParse_F83_FieldRules(t *testing.T) {
	r := func(m, old, new string) string { return strings.Replace(m, old, new, 1) }
	path := func(p string) string { return r(sealed, "path: hosts/app-host-02/.env.sops", "path: "+p) }
	cases := map[string]struct{ manifest, msg string }{
		"mixed forms":           {r(minted, "name: MYAPP_DATA_KEY\n", "name: MYAPP_DATA_KEY\npath: a/b\n"), "both"},
		"path then minted_for":  {r(sealed, "path:", "minted_for: app-host-02\npath:"), "both"},
		"no identity":           {"mintmark-accept/v1\n" + common, "no identity"},
		"minted_for alone":      {r(minted, "name: MYAPP_DATA_KEY\n", ""), "name is missing"},
		"name alone":            {r(minted, "minted_for: app-host-02\n", ""), "minted_for is missing"},
		"from equals to":        {r(minted, "to_sha256: "+to, "to_sha256: "+from), "must differ"},
		"hash upper case":       {r(minted, from, strings.ToUpper(from)), "from_sha256 is not"},
		"host upper case":       {r(minted, "app-host-02", "App-host-02"), "minted_for is not"},
		"name rule":             {r(minted, "MYAPP_DATA_KEY", "myapp_data_key"), "name is not"},
		"name sops_":            {r(minted, "MYAPP_DATA_KEY", "SOPS_KEY"), "SOPS_"},
		"path leading slash":    {path("/hosts/a/.env.sops"), "path"},
		"path dot-dot":          {path("hosts/../a"), "path"},
		"path dot":              {path("hosts/./a"), "path"},
		"path empty segment":    {path("hosts//a"), "path"},
		"path trailing slash":   {path("hosts/a/"), "path"},
		"path leading space":    {path(" hosts/a"), "space"},
		"path bidi":             {path("hosts/a\u202eb"), "U+202E"},
		"path zero width":       {path("hosts/a\u200bb"), "U+200B"},
		"path too long":         {path(strings.Repeat("a", 4097)), "path"},
		"reason empty":          {r(minted, "reason: suspected leak; data re-encrypted with the new key first", "reason: "), "reason is not"},
		"reason too long":       {r(minted, "suspected leak; data re-encrypted with the new key first", strings.Repeat("x", 201)), "1 to 200"},
		"reason bidi":           {r(minted, "suspected leak", "suspected ‮leak"), "U+202E"},
		"reason trailing space": {r(minted, "with the new key first", "with the new key first "), "starts or ends"},
		"accepted_at offset":    {r(minted, "2026-12-06T09:10:11Z", "2026-12-06T09:10:11+00:00"), "accepted_at is not"},
		"order":                 {r(minted, "minted_for: app-host-02\nname: MYAPP_DATA_KEY\n", "name: MYAPP_DATA_KEY\nminted_for: app-host-02\n"), "out of order"},
		"common out of order":   {r(minted, "from_sha256: "+from+"\nto_sha256: "+to+"\n", "to_sha256: "+to+"\nfrom_sha256: "+from+"\n"), "out of order"},
		"repeat":                {r(minted, "reason:", "reason: x\nreason:"), "repeats"},
		"unknown key":           {r(minted, "reason:", "rotation: allowed\nreason:"), "unknown field"},
		"missing accepted_at":   {r(minted, "accepted_at: 2026-12-06T09:10:11Z\n", ""), "accepted_at is missing"},
		"missing accepted_by":   {r(minted, "accepted_by: alice\n", ""), "accepted_by is missing"},
		"accepted_by pattern":   {r(minted, "accepted_by: alice", "accepted_by: Alice"), "accepted_by is not"},
		"accepted_by after at":  {r(minted, "accepted_by: alice\naccepted_at: 2026-12-06T09:10:11Z\n", "accepted_at: 2026-12-06T09:10:11Z\naccepted_by: alice\n"), "out of order"},
		"seal version line":     {r(minted, "mintmark-accept/v1", "mintmark-seal/v1"), "first line"},
		"version 2":             {r(minted, "mintmark-accept/v1", "mintmark-accept/v2"), "unsupported approval version"},
		"tab":                   {r(minted, "reason: ", "reason:\t"), "control character"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(withSig(t, c.manifest))
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("Parse accepted it, or returned %v", err)
			}
			if !strings.Contains(e.Msg, c.msg) {
				t.Errorf("got %q, want it to contain %q", e.Error(), c.msg)
			}
		})
	}
	// Any other clean path is fine, up to the longest.
	for _, p := range []string{"hosts/a/mail v2.env.sops", "mail(v2)", "a,b", "~a", "a+b@c", `a\b`, "café", "a: b", strings.Repeat("a", 4096)} {
		if a, err := Parse(withSig(t, path(p))); err != nil {
			t.Errorf("%.40q: %v", p, err)
		} else if a.Path != p {
			t.Errorf("%.40q read as %.40q", p, a.Path)
		}
	}
}

// TestParse_F83_Structure: layout problems fail, and the bound is 8 KiB.
func TestParse_F83_Structure(t *testing.T) {
	good := withSig(t, minted)
	for name, data := range map[string][]byte{
		"empty":               nil,
		"manifest only":       []byte(minted),
		"no signature":        append([]byte(minted), '\n'),
		"content after armor": append(append([]byte{}, good...), "x\n"...),
		"no final LF":         good[:len(good)-1],
		"over 8 KiB":          append(append([]byte{}, good...), bytes.Repeat([]byte("x"), MaxSize)...),
	} {
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestEmit_RoundTrip: Emit writes exactly the manifest Parse accepts, for both forms.
func TestEmit_RoundTrip(t *testing.T) {
	for _, m := range []string{minted, sealed} {
		a, err := Parse(withSig(t, m))
		if err != nil {
			t.Fatal(err)
		}
		if got := string(Emit(a.Fields)); got != m {
			t.Errorf("Emit = %q, want %q", got, m)
		}
	}
}

// FuzzParse: Parse never panics, and every approval it accepts re-emits byte for byte.
func FuzzParse(f *testing.F) {
	sig := "\n-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n"
	f.Add([]byte(minted + sig))
	f.Add([]byte(sealed + sig))
	f.Add([]byte("mintmark-accept/v1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := Parse(data)
		if err != nil {
			return
		}
		if !bytes.Equal(Emit(a.Fields), a.Manifest) {
			t.Errorf("accepted approval does not re-emit identically:\n%q\n%q", a.Manifest, Emit(a.Fields))
		}
	})
}

// TestMaxSize_64_HybridSignatureFits: an approval with the largest fields, for a file whose path
// is 1,500 bytes, signed by a real ssh-keygen with a post-quantum key (issue #64), is within MaxSize.
func TestMaxSize_64_HybridSignatureFits(t *testing.T) {
	label := strings.Repeat("h", 63)
	m := []byte("mintmark-accept/v1\npath: " + strings.Repeat("directory/", 150)[:1499] + "x\nfrom_sha256: " + from + "\nto_sha256: " + to +
		"\nreason: " + strings.Repeat("\U0001F511", 200) + "\naccepted_by: " + label + "\naccepted_at: 2026-12-06T09:10:11Z\n")
	data := append(append(m, '\n'), testkit.Sign(t, testkit.NewHybridKey(t, label).Private, m, Namespace, "")...)
	if _, err := Parse(data); err != nil {
		t.Errorf("an approval of %d bytes: %v", len(data), err)
	}
	t.Logf("%d of %d bytes", len(data), MaxSize)
}
