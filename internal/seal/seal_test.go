package seal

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

// signature returns a real armored signature. Parse checks grammar, not the signature.
func signature(t *testing.T) []byte {
	t.Helper()
	armorOnce.Do(func() {
		k := testkit.NewOperatorKey(t)
		armor = testkit.Sign(t, k.Private, []byte("x"), Namespace, "")
	})
	return armor
}

func withSig(t *testing.T, manifest []byte) []byte {
	t.Helper()
	return append(append(append([]byte{}, manifest...), '\n'), signature(t)...)
}

const hash = "41d0b3f5c9a2e8d17f6b4c0a9e3d2f1b8c7a6e5d4c3b2a1f0e9d8c7b6a5f47be"

const dotenvManifest = "mintmark-seal/v1\n" +
	"content_sha256: " + hash + "\n" +
	"names: SMTP_PASSWORD,VENDOR_API_TOKEN\n" +
	"sealed_by: alice\n" +
	"sealed_at: 2026-12-06T09:10:11Z\n"

const otherManifest = "mintmark-seal/v1\n" +
	"content_sha256: " + hash + "\n" +
	"sealed_by: alice\n" +
	"sealed_at: 2026-12-06T09:10:11Z\n"

// TestParse_F72_ContractExample: the contract's example parses into its fields, dotenv and not.
func TestParse_F72_ContractExample(t *testing.T) {
	s, err := Parse(withSig(t, []byte(dotenvManifest)))
	if err != nil {
		t.Fatal(err)
	}
	want := Fields{ContentSHA256: hash, Names: []string{"SMTP_PASSWORD", "VENDOR_API_TOKEN"}, SealedBy: "alice", SealedAt: time.Date(2026, 12, 6, 9, 10, 11, 0, time.UTC)}
	if s.ContentSHA256 != want.ContentSHA256 || strings.Join(s.Names, ",") != strings.Join(want.Names, ",") || s.SealedBy != want.SealedBy || !s.SealedAt.Equal(want.SealedAt) {
		t.Errorf("Fields = %+v, want %+v", s.Fields, want)
	}
	if string(s.Manifest) != dotenvManifest || len(s.Signature) == 0 {
		t.Errorf("Manifest %q, signature %d bytes", s.Manifest, len(s.Signature))
	}
	if err := s.CheckFormat(true); err != nil {
		t.Errorf("dotenv seal with names: %v", err)
	}
	if err := s.CheckFormat(false); err == nil || !strings.Contains(err.Error(), "names") {
		t.Errorf("non-dotenv file with names: %v", err)
	}

	o, err := Parse(withSig(t, []byte(otherManifest)))
	if err != nil {
		t.Fatal(err)
	}
	if o.Names != nil {
		t.Errorf("Names = %q, want none", o.Names)
	}
	if err := o.CheckFormat(false); err != nil {
		t.Errorf("non-dotenv seal without names: %v", err)
	}
	if err := o.CheckFormat(true); err == nil || !strings.Contains(err.Error(), "names") {
		t.Errorf("dotenv file without names: %v", err)
	}
}

// TestParse_F72_FieldRules: every rule of the contract's field table fails its counterexamples,
// naming the problem.
func TestParse_F72_FieldRules(t *testing.T) {
	replace := func(old, new string) string { return strings.Replace(dotenvManifest, old, new, 1) }
	names := func(v string) string { return replace("names: SMTP_PASSWORD,VENDOR_API_TOKEN", "names: "+v) }
	many := make([]string, 1025)
	for i := range many {
		many[i] = "N" + strings.Repeat("0", 4-len(itoa(i))) + itoa(i)
	}
	cases := map[string]struct{ manifest, msg string }{
		"hash upper case":         {replace(hash, strings.ToUpper(hash)), "content_sha256 is not"},
		"hash short":              {replace(hash, hash[:63]), "content_sha256 is not"},
		"names unsorted":          {names("VENDOR_API_TOKEN,SMTP_PASSWORD"), "sorted"},
		"names duplicate":         {names("SMTP_PASSWORD,SMTP_PASSWORD"), "twice"},
		"names space":             {names("SMTP_PASSWORD, VENDOR_API_TOKEN"), "not a valid"},
		"names empty item":        {names("SMTP_PASSWORD,,VENDOR_API_TOKEN"), "not a valid"},
		"names trailing comma":    {names("SMTP_PASSWORD,"), "not a valid"},
		"names leading digit":     {names("1PASSWORD"), "not a valid"},
		"names hyphen":            {names("SMTP-PASSWORD"), "not a valid"},
		"names too long":          {names("A" + strings.Repeat("B", 128)), "not a valid"},
		"names sops_":             {names("sops_version"), "sops_"},
		"names too many":          {names(strings.Join(many, ",")), "1 to 1024"},
		"sealed_at offset":        {replace("2026-12-06T09:10:11Z", "2026-12-06T09:10:11+00:00"), "sealed_at is not"},
		"sealed_at impossible":    {replace("2026-12-06T09:10:11Z", "2026-02-30T09:10:11Z"), "sealed_at is not"},
		"order":                   {"mintmark-seal/v1\nsealed_by: alice\nsealed_at: 2026-12-06T09:10:11Z\ncontent_sha256: " + hash + "\n", "out of order"},
		"names after sealed_at":   {"mintmark-seal/v1\ncontent_sha256: " + hash + "\nsealed_by: alice\nsealed_at: 2026-12-06T09:10:11Z\nnames: A\n", "out of order"},
		"sealed_by after at":      {replace("sealed_by: alice\nsealed_at: 2026-12-06T09:10:11Z\n", "sealed_at: 2026-12-06T09:10:11Z\nsealed_by: alice\n"), "out of order"},
		"missing sealed_by":       {replace("sealed_by: alice\n", ""), "sealed_by is missing"},
		"sealed_by upper case":    {replace("sealed_by: alice", "sealed_by: Alice"), "sealed_by is not"},
		"sealed_by space":         {replace("sealed_by: alice", "sealed_by: alice smith"), "sealed_by is not"},
		"sealed_by empty":         {replace("sealed_by: alice", "sealed_by: "), "sealed_by is not"},
		"repeat":                  {replace("sealed_at:", "names: A\nsealed_at:"), "repeats"},
		"unknown key":             {replace("sealed_at:", "comment: hi\nsealed_at:"), `unknown field "comment"`},
		"missing hash":            {"mintmark-seal/v1\nsealed_by: alice\nsealed_at: 2026-12-06T09:10:11Z\n", "content_sha256 is missing"},
		"missing sealed_at":       {"mintmark-seal/v1\ncontent_sha256: " + hash + "\nsealed_by: alice\n", "sealed_at is missing"},
		"receipt version line":    {replace("mintmark-seal/v1", "mintmark/v1"), "first line"},
		"version 2":               {replace("mintmark-seal/v1", "mintmark-seal/v2"), "unsupported seal version"},
		"tab":                     {replace("names: ", "names:\t"), "control character"},
		"CR":                      {strings.ReplaceAll(dotenvManifest, "\n", "\r\n"), "control character"},
		"two spaces after colon":  {replace("names: ", "names:  "), "more than one space"},
		"empty line in manifest":  {replace("names:", "\nnames:"), "is missing"},
		"approval line in a seal": {replace("sealed_at:", "reason: x\nsealed_at:"), "unknown field"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(withSig(t, []byte(c.manifest)))
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("Parse accepted it, or returned %v", err)
			}
			if !strings.Contains(e.Msg, c.msg) {
				t.Errorf("got %q, want it to contain %q", e.Error(), c.msg)
			}
		})
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

// TestParse_F72_Structure: layout problems fail, and the bound is 64 KiB.
func TestParse_F72_Structure(t *testing.T) {
	good := withSig(t, []byte(dotenvManifest))
	for name, data := range map[string][]byte{
		"empty":                 nil,
		"no signature":          append([]byte(dotenvManifest), '\n'),
		"manifest only":         []byte(dotenvManifest),
		"content after armor":   append(append([]byte{}, good...), "x\n"...),
		"no final LF":           good[:len(good)-1],
		"not UTF-8":             bytes.Replace(good, []byte("SMTP"), []byte("SM\xffP"), 1),
		"over 64 KiB":           append(append([]byte{}, good...), bytes.Repeat([]byte("x"), MaxSize)...),
		"two blank lines":       append(append([]byte(dotenvManifest), '\n', '\n'), signature(t)...),
		"signature then manif.": append(append([]byte{}, signature(t)...), dotenvManifest...),
	} {
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Many names still fit: 1,024 eight-character names is about 9 KiB.
	many := make([]string, 1024)
	for i := range many {
		many[i] = "NAME" + strings.Repeat("0", 4-len(itoa(i))) + itoa(i)
	}
	m := strings.Replace(dotenvManifest, "SMTP_PASSWORD,VENDOR_API_TOKEN", strings.Join(many, ","), 1)
	if _, err := Parse(withSig(t, []byte(m))); err != nil {
		t.Errorf("1,024 names: %v", err)
	}
}

// TestEmit_RoundTrip: Emit writes exactly the manifest Parse accepts, and ForSigner changes only
// sealed_by (FR-010, F85).
func TestEmit_RoundTrip(t *testing.T) {
	f := Fields{ContentSHA256: hash, Names: []string{"SMTP_PASSWORD", "VENDOR_API_TOKEN"}, SealedBy: "alice", SealedAt: time.Date(2026, 12, 6, 9, 10, 11, 0, time.UTC)}
	if got := string(Emit(f)); got != dotenvManifest {
		t.Errorf("Emit = %q, want %q", got, dotenvManifest)
	}
	f.Names = nil
	if got := string(Emit(f)); got != otherManifest {
		t.Errorf("Emit = %q, want %q", got, otherManifest)
	}
	s, err := Parse(withSig(t, []byte(dotenvManifest)))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(ForSigner(s, "alice")); got != dotenvManifest {
		t.Errorf("ForSigner with the same name changed the manifest:\n%s", got)
	}
	m := ForSigner(s, "bob")
	if want := strings.Replace(dotenvManifest, "sealed_by: alice\n", "sealed_by: bob\n", 1); string(m) != want {
		t.Errorf("ForSigner = %q, want %q", m, want)
	}
	k := testkit.NewOperatorKey(t)
	newSig := testkit.Sign(t, k.Private, m, Namespace, "")
	resigned, err := Parse(Assemble(m, newSig))
	if err != nil {
		t.Fatalf("re-signed seal does not parse: %v", err)
	}
	if resigned.SealedBy != "bob" || !resigned.SealedAt.Equal(s.SealedAt) || resigned.ContentSHA256 != s.ContentSHA256 {
		t.Errorf("re-signed seal fields = %+v", resigned.Fields)
	}
}

// FuzzParse: Parse never panics, and every seal it accepts re-emits byte for byte.
func FuzzParse(f *testing.F) {
	sig := "\n-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n"
	f.Add([]byte(dotenvManifest + sig))
	f.Add([]byte(otherManifest + sig))
	f.Add([]byte("mintmark-seal/v1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Parse(data)
		if err != nil {
			return
		}
		if !bytes.Equal(Emit(s.Fields), s.Manifest) {
			t.Errorf("accepted seal does not re-emit identically:\n%q\n%q", s.Manifest, Emit(s.Fields))
		}
	})
}
