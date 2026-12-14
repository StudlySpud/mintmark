package policy

import (
	"strconv"
	"strings"
	"testing"
)

// withKey replaces the line of minimal that starts with key with line ("" drops it).
func withKey(t *testing.T, key, line string) string {
	t.Helper()
	var out []string
	found := false
	for _, l := range strings.SplitAfter(minimal, "\n") {
		if strings.HasPrefix(l, key+":") {
			found = true
			if line != "" {
				out = append(out, line+"\n")
			}
			continue
		}
		out = append(out, l)
	}
	if !found {
		t.Fatalf("minimal has no %s line", key)
	}
	return strings.Join(out, "")
}

// TestParse_F86_Keys: serial, sops_config_sha256 and repository parse when well formed.
func TestParse_F86_Keys(t *testing.T) {
	h := strings.Repeat("ab", 32)
	doc := withKey(t, "serial", "serial: 9007199254740991")
	doc = strings.Replace(doc, zeroHash, h, 1)
	doc = strings.Replace(doc, "repository: acme/app", "repository: group/sub.group/my_app-2", 1)
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if p.Serial != MaxSerial || p.SopsConfigSHA256 != h || p.Repository != "group/sub.group/my_app-2" {
		t.Errorf("serial %d, hash %q, repository %q", p.Serial, p.SopsConfigSHA256, p.Repository)
	}
	p, err = Parse([]byte(strings.Replace(minimal, "sops_config_sha256: "+zeroHash, "sops_config_sha256: \""+h+"\"", 1)))
	if err != nil || p.Serial != 1 || p.SopsConfigSHA256 != h || p.Repository != "acme/app" {
		t.Fatalf("a quoted hash: %+v %v", p, err)
	}
}

// TestParse_F86_Missing: a policy without any of the three keys is refused, saying how to fix it.
// There is no older grammar to accept: Mintmark was never deployed without them.
func TestParse_F86_Missing(t *testing.T) {
	for key, want := range map[string]string{
		"serial":             "serial is missing: sign the policy again with mintmark sign, which sets it",
		"sops_config_sha256": "sops_config_sha256 is missing: sign the policy again with mintmark sign, which sets it",
		"repository":         "repository is missing: name the repository this policy belongs to",
	} {
		_, err := Parse([]byte(withKey(t, key, "")))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("without %s: %v", key, err)
		}
	}
}

// TestParse_F86_Refused: every malformed serial, hash or repository fails on its line, naming
// the key.
func TestParse_F86_Refused(t *testing.T) {
	h := strings.Repeat("0", 64)
	cases := map[string]string{
		"serial zero":           "serial: 0",
		"serial negative":       "serial: -1",
		"serial plus":           "serial: +1",
		"serial leading zero":   "serial: 01",
		"serial underscore":     "serial: 1_000",
		"serial hex":            "serial: 0x10",
		"serial float":          "serial: 1.0",
		"serial exponent":       "serial: 1e3",
		"serial quoted":         `serial: "1"`,
		"serial over 2^53-1":    "serial: 9007199254740992",
		"serial huge":           "serial: 99999999999999999999999",
		"serial list":           "serial: [1]",
		"serial empty":          "serial:",
		"hash uppercase":        "sops_config_sha256: " + strings.Repeat("A", 64),
		"hash short":            "sops_config_sha256: " + h[:63],
		"hash long":             "sops_config_sha256: " + h + "0",
		"hash not hex":          "sops_config_sha256: " + h[:63] + "g",
		"hash prefixed":         "sops_config_sha256: sha256:" + h,
		"hash number":           "sops_config_sha256: 1",
		"hash empty":            "sops_config_sha256:",
		"repository one part":   "repository: app",
		"repository empty":      "repository:",
		"repository empty part": "repository: acme//app",
		"repository trailing":   "repository: acme/app/",
		"repository dot dot":    "repository: acme/..",
		"repository dot":        "repository: ./app",
		"repository dash first": "repository: acme/-app",
		"repository space":      `repository: "acme/my app"`,
		"repository URL":        "repository: https://github.com/acme/app",
		"repository host":       "repository: github.com:acme/app",
		"repository 9 parts":    "repository: a/b/c/d/e/f/g/h/i",
		"repository too long":   "repository: acme/" + strings.Repeat("a", 251),
		"repository a list":     "repository: [acme/app]",
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			key, _, _ := strings.Cut(line, ":")
			doc := withKey(t, key, line)
			wantLine := strings.Count(doc[:strings.Index(doc, line)], "\n") + 1
			_, err := Parse([]byte(doc))
			if err == nil || !strings.Contains(err.Error(), "policy line "+strconv.Itoa(wantLine)+":") || !strings.Contains(err.Error(), key) {
				t.Fatalf("got %v, want a refusal on line %d naming %s", err, wantLine, key)
			}
		})
	}
	if _, err := Parse([]byte("serial: 2\n" + minimal)); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("duplicate serial: %v", err)
	}
	if !ValidRepository("acme/"+strings.Repeat("a", 100)) || ValidRepository("acme/"+strings.Repeat("a", 101)) {
		t.Error("segment length limit is not 100")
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

// TestCheckOrder_F86: a replacing policy must have a greater serial than its base; with no
// policy in the base (first setup) any serial passes. There is no other exception.
func TestCheckOrder_F86(t *testing.T) {
	at := func(n uint64) *Policy { return &Policy{Serial: n} }
	for _, c := range []struct {
		base *Policy
		next uint64
		ok   bool
	}{
		{nil, 1, true},     // first setup
		{nil, 900, true},   // first setup at any serial
		{at(4), 5, true},   // the next one
		{at(4), 900, true}, // gaps are fine
		{at(5), 5, false},  // same serial: another policy signed with the same number, or a replay
		{at(5), 4, false},  // restored
		{at(1), 0, false},  // never parsed, but CheckOrder alone still refuses it
	} {
		err := CheckOrder(c.base, at(c.next))
		if (err == nil) != c.ok {
			t.Errorf("base %+v next %d: %v", c.base, c.next, err)
		}
		if err != nil && !strings.Contains(err.Error(), "older policy may have been restored") {
			t.Errorf("message does not explain: %v", err)
		}
	}
}

// TestCheckRepository_F86: the policy's repository must be exactly the one expected.
func TestCheckRepository_F86(t *testing.T) {
	p := &Policy{Repository: "acme/app"}
	if err := CheckRepository(p, "acme/app"); err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{"acme/other", "Acme/app", "acme/app/", "", "acme/app "} {
		err := CheckRepository(p, other)
		if err == nil || !strings.Contains(err.Error(), "cannot be copied from another repository") {
			t.Errorf("%q: %v", other, err)
		}
	}
}

// TestValidRepository_F86_LeadingDot: review L2. A segment may start with '.', as GitHub's
// acme/.github does; "." and ".." never pass.
func TestValidRepository_F86_LeadingDot(t *testing.T) {
	for s, want := range map[string]bool{
		"acme/.github": true, ".acme/app": true, "acme/..app": true,
		"acme/.": false, "acme/..": false, "./app": false, "acme/../app": false,
	} {
		if got := ValidRepository(s); got != want {
			t.Errorf("ValidRepository(%q) = %v, want %v", s, got, want)
		}
	}
}
