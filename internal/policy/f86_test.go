package policy

import (
	"strings"
	"testing"
)

// TestParse_F86_Keys: serial and sops_config_sha256 parse when well formed.
func TestParse_F86_Keys(t *testing.T) {
	h := strings.Repeat("ab", 32)
	p, err := Parse([]byte("serial: 9007199254740991\nsops_config_sha256: " + h + "\n" + minimal))
	if err != nil {
		t.Fatal(err)
	}
	if p.Serial != MaxSerial || p.SopsConfigSHA256 != h {
		t.Errorf("serial %d, hash %q", p.Serial, p.SopsConfigSHA256)
	}
	p, err = Parse([]byte("serial: 1\nsops_config_sha256: \"" + h + "\"\n" + minimal))
	if err != nil || p.Serial != 1 {
		t.Fatalf("serial 1 with a quoted hash: %v", err)
	}
	// Absent keys leave the zero values (they become required with milestone 3's fixtures, T023).
	p, err = Parse([]byte(minimal))
	if err != nil || p.Serial != 0 || p.SopsConfigSHA256 != "" {
		t.Fatalf("no F86 keys: %+v, %v", p, err)
	}
}

// TestParse_F86_Refused: every malformed serial or hash fails on its line, naming the key.
func TestParse_F86_Refused(t *testing.T) {
	h := strings.Repeat("0", 64)
	cases := map[string]string{
		"serial zero":         "serial: 0",
		"serial negative":     "serial: -1",
		"serial plus":         "serial: +1",
		"serial leading zero": "serial: 01",
		"serial underscore":   "serial: 1_000",
		"serial hex":          "serial: 0x10",
		"serial float":        "serial: 1.0",
		"serial exponent":     "serial: 1e3",
		"serial quoted":       `serial: "1"`,
		"serial over 2^53-1":  "serial: 9007199254740992",
		"serial huge":         "serial: 99999999999999999999999",
		"serial list":         "serial: [1]",
		"serial empty":        "serial:",
		"hash uppercase":      "sops_config_sha256: " + strings.Repeat("A", 64),
		"hash short":          "sops_config_sha256: " + h[:63],
		"hash long":           "sops_config_sha256: " + h + "0",
		"hash not hex":        "sops_config_sha256: " + h[:63] + "g",
		"hash prefixed":       "sops_config_sha256: sha256:" + h,
		"hash number":         "sops_config_sha256: 1",
		"hash empty":          "sops_config_sha256:",
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(line + "\n" + minimal))
			key, _, _ := strings.Cut(line, ":")
			if err == nil || !strings.Contains(err.Error(), "policy line 1") || !strings.Contains(err.Error(), key) {
				t.Fatalf("got %v, want a refusal on line 1 naming %s", err, key)
			}
		})
	}
	if _, err := Parse([]byte("serial: 1\nserial: 2\n" + minimal)); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("duplicate serial: %v", err)
	}
}

// TestCheckSopsConfig_F86: .sops.yaml must be exactly the bytes the policy names.
func TestCheckSopsConfig_F86(t *testing.T) {
	sops := []byte("creation_rules:\n  - path_regex: '^x/'\n    age: 'age1x'\n")
	p := &Policy{SopsConfigSHA256: SHA256(sops)}
	if err := CheckSopsConfig(p, sops); err != nil {
		t.Fatalf("matching .sops.yaml refused: %v", err)
	}
	for name, other := range map[string][]byte{
		"one byte changed": append([]byte(nil), append(sops[:len(sops)-1:len(sops)-1], ' ')...),
		"trailing newline": append(append([]byte(nil), sops...), '\n'),
		"empty":            {},
	} {
		err := CheckSopsConfig(p, other)
		if err == nil || !strings.Contains(err.Error(), "does not match the policy's sops_config_sha256") ||
			!strings.Contains(err.Error(), "mintmark sign") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := CheckSopsConfig(&Policy{}, sops); err == nil || !strings.Contains(err.Error(), "no sops_config_sha256") {
		t.Errorf("policy without the hash: %v", err)
	}
	if SHA256([]byte("")) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Error("SHA256 is not lowercase hex SHA-256")
	}
}

// TestCheckOrder_F86: a replacing policy must have a greater serial than its base.
func TestCheckOrder_F86(t *testing.T) {
	at := func(n uint64) *Policy { return &Policy{Serial: n} }
	for _, c := range []struct {
		base *Policy
		next uint64
		ok   bool
	}{
		{nil, 1, true},     // first setup
		{at(0), 1, true},   // base from before F86
		{at(4), 5, true},   // the next one
		{at(4), 900, true}, // gaps are fine
		{at(5), 5, false},  // same serial: another policy signed with the same number, or a replay
		{at(5), 4, false},  // restored
		{nil, 0, false},    // the replacing policy must carry a serial
	} {
		err := CheckOrder(c.base, at(c.next))
		if (err == nil) != c.ok {
			t.Errorf("base %+v next %d: %v", c.base, c.next, err)
		}
		if err != nil && c.next != 0 && !strings.Contains(err.Error(), "older policy may have been restored") {
			t.Errorf("message does not explain: %v", err)
		}
	}
}
