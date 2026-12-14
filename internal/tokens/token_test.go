package tokens

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// TestToken_F20_Format: a new token is mmk_ + id + _ + 32 random bytes in unpadded base64url,
// its id tok_ + 22 alphanumerics, and no two are alike.
func TestToken_F20_Format(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		id, tok, hash, err := New()
		if err != nil {
			t.Fatal(err)
		}
		if !Grammar.MatchString(tok) || len(tok) != 74 {
			t.Fatalf("token %d is not in the grammar (length %d)", i, len(tok))
		}
		if !ValidID(id) || !strings.HasPrefix(tok, "mmk_"+id+"_") {
			t.Fatalf("token %d: id %q is not tok_ + 22 alphanumerics at the token's start", i, id)
		}
		got, ok := ParseToken(tok)
		if !ok || got != id {
			t.Fatalf("token %d: ParseToken gave %q, %v; want its id", i, got, ok)
		}
		secret, err := base64.RawURLEncoding.DecodeString(tok[len("mmk_"+id+"_"):])
		if err != nil || len(secret) != 32 {
			t.Fatalf("token %d: secret is not 32 bytes of unpadded base64url", i)
		}
		if hash != Hash(tok) {
			t.Fatalf("token %d: hash is not the hash of the token", i)
		}
		if seen[tok] || seen[id] {
			t.Fatalf("token %d repeats an earlier token or id", i)
		}
		seen[tok], seen[id] = true, true
	}
}

// TestToken_F20_IDUnbiased: id bytes at or above 248 are drawn again, not folded into the
// first characters.
func TestToken_F20_IDUnbiased(t *testing.T) {
	src := append(bytes.Repeat([]byte{255, 248, 0}, 22), make([]byte, 32)...)
	id, _, _, err := newFrom(bytes.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	if id != "tok_AAAAAAAAAAAAAAAAAAAAAA" {
		t.Fatalf("id = %q, want tok_ and 22 A: bytes 248 and above must be redrawn", id)
	}
}

// TestToken_F21_OnlyHashStored: the store holds a token's SHA-256 and never the token or its
// secret part.
func TestToken_F21_OnlyHashStored(t *testing.T) {
	id, tok, hash, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := Time(time.Now())
	s := &Store{Tokens: []Token{{ID: id, Name: "agent-cloud", SHA256: hash, Hosts: []string{"app-host-01"}, Created: now}}}
	out := s.Marshal()
	secret := tok[len("mmk_"+id+"_"):]
	if bytes.Contains(out, []byte(tok)) || bytes.Contains(out, []byte(secret)) {
		t.Fatal("tokens.json holds the token or its secret part (F21)")
	}
	if !bytes.Contains(out, []byte(`"sha256":"`+Hash(tok)+`"`)) {
		t.Fatalf("tokens.json does not hold the token's SHA-256:\n%s", out)
	}
	back, err := Parse(out)
	if err != nil {
		t.Fatalf("the store does not read back: %v", err)
	}
	if !Matches(tok, back.ByID(id).SHA256) {
		t.Fatal("the stored hash does not match its token")
	}
}

// TestToken_N4_ConstantTimeAndDummyCompare: the check is one constant-time comparison, also
// for an unknown id, against a fixed dummy hash, and only the right token matches.
func TestToken_N4_ConstantTimeAndDummyCompare(t *testing.T) {
	_, tok, hash, err := New()
	if err != nil {
		t.Fatal(err)
	}
	_, other, _, err := New()
	if err != nil {
		t.Fatal(err)
	}
	orig := compare
	t.Cleanup(func() { compare = orig })
	var calls int
	var against []string
	compare = func(x, y []byte) int {
		calls++
		against = append(against, string(y))
		return orig(x, y)
	}
	for _, c := range []struct {
		name, token, stored string
		want                bool
	}{
		{"right token", tok, hash, true},
		{"wrong token for the id", other, hash, false},
		{"unknown id", tok, "", false},
	} {
		calls, against = 0, nil
		if got := Matches(c.token, c.stored); got != c.want {
			t.Errorf("%s: Matches = %v, want %v", c.name, got, c.want)
		}
		if calls != 1 {
			t.Errorf("%s: %d constant-time comparisons, want exactly 1 (N4)", c.name, calls)
		}
		if c.stored == "" && (len(against) != 1 || against[0] != dummyHash) {
			t.Errorf("%s: an unknown id must be compared against the dummy hash", c.name)
		}
	}
}

// FuzzTokenParse: ParseToken accepts exactly the grammar and returns the id at its fixed place.
func FuzzTokenParse(f *testing.F) {
	_, tok, _, err := New()
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{tok, "", "mmk_", "mmk_tok_AAAAAAAAAAAAAAAAAAAAAA_" + strings.Repeat("_", 43), tok + "\n", " " + tok,
		"mmk_tok_AAAAAAAAAAAAAAAAAAAAA_" + strings.Repeat("a", 44), "mmk_tok_AAAAAAAAAAAAAAAAAAAAAA_" + strings.Repeat("a", 42) + "=", "mmk_tok_ÄAAAAAAAAAAAAAAAAAAAAA_" + strings.Repeat("a", 42)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		id, ok := ParseToken(s)
		if ok != Grammar.MatchString(s) {
			t.Fatalf("ParseToken = %v but the grammar says %v", ok, !ok)
		}
		if ok && (!ValidID(id) || s[4:30] != id || len(s) != 74) {
			t.Fatalf("ParseToken returned id %q not at the token's fixed place", id)
		}
		if !ok && id != "" {
			t.Fatal("a refused token returned an id")
		}
	})
}
