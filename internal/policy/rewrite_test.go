package policy

import (
	"strings"
	"testing"
)

// TestSetSigned_R12: serial goes up by one and the hash is set, on their own lines; every other
// byte, comments included, is kept; missing keys are added at the end.
func TestSetSigned_R12(t *testing.T) {
	h := strings.Repeat("ab", 32)
	in := "# the policy\nserial: 41   # bumped by sign\nsops_config_sha256: " + zeroHash + "\nrepository: acme/app\n" + strings.TrimPrefix(minimal, f86Keys)
	out, st, err := SetSigned([]byte(in), h)
	if err != nil {
		t.Fatal(err)
	}
	// The line's comment is kept, after one space.
	want := "# the policy\nserial: 42 # bumped by sign\nsops_config_sha256: " + h + "\nrepository: acme/app\n" + strings.TrimPrefix(minimal, f86Keys)
	if string(out) != want {
		t.Fatalf("got\n%s\nwant\n%s", out, want)
	}
	if st.OldSerial != 41 || st.NewSerial != 42 || st.SopsConfigSHA256 != h {
		t.Errorf("stamp %+v", st)
	}
	p, err := Parse(out)
	if err != nil || p.Serial != 42 || p.SopsConfigSHA256 != h {
		t.Fatalf("rewritten policy: %+v %v", p, err)
	}

	// Without either key (a new policy): both appended, serial 1; a missing final newline is added.
	bare := "repository: acme/app\n" + strings.TrimSuffix(strings.TrimPrefix(minimal, f86Keys), "\n")
	out, st, err = SetSigned([]byte(bare), h)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != bare+"\nserial: 1\nsops_config_sha256: "+h+"\n" || st.OldSerial != 0 || st.NewSerial != 1 {
		t.Fatalf("got %q, %+v", out, st)
	}
	if _, err := Parse(out); err != nil {
		t.Fatalf("appended keys do not parse: %v", err)
	}

	// Signing twice moves the serial on each time.
	again, st, _ := SetSigned(out, h)
	if st.NewSerial != 2 || !strings.Contains(string(again), "\nserial: 2\n") {
		t.Fatalf("second sign: %+v\n%s", st, again)
	}
}

// TestSetSigned_Refused: anything SetSigned cannot rewrite in place is refused, never repaired.
func TestSetSigned_Refused(t *testing.T) {
	h := strings.Repeat("ab", 32)
	rest := strings.TrimPrefix(minimal, f86Keys)
	for name, doc := range map[string]string{
		"value on the next line": "serial:\n  5\n" + rest,
		"bad serial":             "serial: -3\n" + rest,
		"serial at its maximum":  "serial: 9007199254740991\n" + rest,
		"flow mapping":           "{serial: 1, repository: acme/app}\n",
		"not YAML":               "serial: [\n",
		"duplicate serial":       "serial: 1\nserial: 2\n" + rest,
		"hash quoted":            "sops_config_sha256: \"" + h + "\"\n" + strings.Replace(rest, "sops_config_sha256: "+zeroHash+"\n", "", 1),
		"hash on two lines":      "sops_config_sha256: \"" + h + "\n  hosts: x\"\n" + strings.Replace(rest, "sops_config_sha256: "+zeroHash+"\n", "", 1),
		"hash not hex":           "sops_config_sha256: TODO\n" + strings.Replace(rest, "sops_config_sha256: "+zeroHash+"\n", "", 1),
	} {
		if _, _, err := SetSigned([]byte(doc), h); err == nil {
			t.Errorf("%s: rewritten", name)
		}
	}
	if _, _, err := SetSigned([]byte(minimal), "nothex"); err == nil {
		t.Error("a bad hash accepted")
	}
}
