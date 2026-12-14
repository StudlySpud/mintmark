package mint

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
)

// TestGenerate_F3_Types: each type's length, alphabet and bounds, and no character a dotenv file
// or Compose would need quoted.
func TestGenerate_F3_Types(t *testing.T) {
	pattern := map[string]*regexp.Regexp{
		TypeBase64:       regexp.MustCompile(`^[A-Za-z0-9+/]+=*$`),
		TypeBase64URL:    regexp.MustCompile(`^[A-Za-z0-9_-]+$`),
		TypeHex:          regexp.MustCompile(`^[0-9a-f]+$`),
		TypeAlphanumeric: regexp.MustCompile(`^[A-Za-z0-9]+$`),
		TypeUUID:         regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`),
	}
	for typ, re := range pattern {
		sizes := []int{MinSize, 33, MaxSize}
		if typ == TypeUUID {
			sizes = []int{0}
		}
		for _, n := range sizes {
			for range 50 {
				v, err := Generate(Secret{Type: typ, Size: n})
				if err != nil {
					t.Fatalf("%s %d: %v", typ, n, err)
				}
				if !re.MatchString(v) || strings.ContainsAny(v, "$'\"` #\n") {
					t.Fatalf("%s %d: %q", typ, n, v)
				}
				var got int
				switch typ {
				case TypeBase64:
					b, err := base64.StdEncoding.DecodeString(v)
					if err != nil {
						t.Fatal(err)
					}
					got = len(b)
				case TypeBase64URL:
					b, err := base64.RawURLEncoding.DecodeString(v)
					if err != nil {
						t.Fatal(err)
					}
					got = len(b)
				case TypeHex:
					b, _ := hex.DecodeString(v)
					got = len(b)
				case TypeAlphanumeric:
					got = len(v)
				case TypeUUID:
					got = 0
				}
				if got != n {
					t.Fatalf("%s: %d, want %d", typ, got, n)
				}
			}
		}
	}
	for _, typ := range []string{TypeBase64, TypeBase64URL, TypeHex, TypeAlphanumeric} {
		for _, n := range []int{0, MinSize - 1, MaxSize + 1} {
			if _, err := Generate(Secret{Type: typ, Size: n}); err == nil {
				t.Errorf("%s accepted size %d", typ, n)
			}
		}
	}
	if _, err := Generate(Secret{Type: "base32", Size: 32}); err == nil {
		t.Error("unknown type accepted")
	}
}

// TestGenerate_Fresh: two values are never the same.
func TestGenerate_Fresh(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		v, _ := Generate(Secret{Type: TypeHex, Size: MinSize})
		if seen[v] {
			t.Fatal("repeated value")
		}
		seen[v] = true
	}
}

// TestAlphanumeric_RejectsBiasedBytes: bytes 248 to 255 are discarded, never folded onto the
// alphabet; the rest map by value mod 62.
func TestAlphanumeric_RejectsBiasedBytes(t *testing.T) {
	in := append(bytes.Repeat([]byte{248, 255, 250}, 10), 0, 61, 62, 247)
	in = append(in, make([]byte, 12)...)
	v, err := alphanumeric(bytes.NewReader(in), 16)
	if err != nil {
		t.Fatal(err)
	}
	// 0→A, 61→9, 62→A (62 mod 62), 247→9 (247 mod 62 = 61), then twelve 0→A.
	if v != "A9A9AAAAAAAAAAAA" {
		t.Fatalf("got %q", v)
	}
}

// TestAlphanumeric_Uniform: 100,000 characters pass a chi-square test against the uniform
// distribution (61 degrees of freedom; 112 is beyond p = 0.0001).
func TestAlphanumeric_Uniform(t *testing.T) {
	counts := map[rune]int{}
	total := 0
	for total < 100_000 {
		v, err := Generate(Secret{Type: TypeAlphanumeric, Size: MaxSize})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range v {
			counts[c]++
			total++
		}
	}
	if len(counts) != 62 {
		t.Fatalf("%d distinct characters", len(counts))
	}
	exp := float64(total) / 62
	chi := 0.0
	for _, n := range counts {
		d := float64(n) - exp
		chi += d * d / exp
	}
	if chi > 112 {
		t.Fatalf("chi-square %.1f over 62 characters", chi)
	}
}

// TestUUID_VersionAndVariant: the version nibble is 4 and the variant bits 10, whatever the
// random bytes.
func TestUUID_VersionAndVariant(t *testing.T) {
	for _, fill := range []byte{0x00, 0xff} {
		v, err := uuid4(bytes.NewReader(bytes.Repeat([]byte{fill}, 16)))
		if err != nil {
			t.Fatal(err)
		}
		if v[14] != '4' || !strings.ContainsRune("89ab", rune(v[19])) {
			t.Fatalf("%q", v)
		}
	}
	id, err := NewUUID()
	if err != nil || len(id) != 36 {
		t.Fatalf("%q %v", id, err)
	}
}
