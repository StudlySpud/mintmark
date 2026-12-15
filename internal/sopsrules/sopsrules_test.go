package sopsrules

import (
	"errors"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

func load(t *testing.T, yaml string) *Rules {
	t.Helper()
	r, err := Load([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func TestRecipientsFor_R6(t *testing.T) {
	_, a := testkit.NewAgeKey(t, true)
	_, b := testkit.NewAgeKey(t, true)
	_, c := testkit.NewAgeKey(t, false)
	r := load(t, "creation_rules:\n"+
		"  - path_regex: ^hosts/app-host-01/\n    age: "+b+", "+a+"\n"+
		"  - path_regex: ^hosts/\n    age: "+c+"\n"+
		"  - age: "+a+"\n")
	for path, want := range map[string][]string{
		"hosts/app-host-01/secrets/myapp/X.env.sops": sorted(a, b), // first match wins
		"hosts/app-host-02/secrets/myapp/X.env.sops": {c},
		"elsewhere/X.env.sops":                       {a}, // no path_regex matches everything
	} {
		got, err := r.RecipientsFor(path)
		if err != nil || strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: got %v, %v", path, got, err)
		}
	}
}

func TestRecipientsFor_R6_Errors(t *testing.T) {
	_, a := testkit.NewAgeKey(t, false)
	for name, c := range map[string]struct{ yaml, msg string }{
		"no match":   {"creation_rules:\n  - path_regex: ^nothing/\n    age: " + a + "\n", "no matching creation rules"},
		"pgp":        {"creation_rules:\n  - pgp: FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4\n", "pgp key"},
		"pgp too":    {"creation_rules:\n  - age: " + a + "\n    pgp: FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4\n", "pgp key"},
		"kms":        {"creation_rules:\n  - kms: arn:aws:kms:us-east-1:111122223333:key/abc\n", "kms key"},
		"key groups": {"creation_rules:\n  - key_groups:\n    - age: [" + a + "]\n    - age: [" + a + "]\n", "key groups"},
		"no rules":   {"destination_rules: []\n", "no creation_rules"},
	} {
		r := load(t, c.yaml)
		_, err := r.RecipientsFor("hosts/app-host-01/X.env.sops")
		if err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.msg)
		}
	}
}

func sorted(a, b string) []string {
	if a < b {
		return []string{a, b}
	}
	return []string{b, a}
}

// TestLoad_RefusesBrokenYAML checks that a .sops.yaml that does not parse is refused when it is
// loaded, before any path is looked up.
func TestLoad_RefusesBrokenYAML(t *testing.T) {
	r, err := Load([]byte("creation_rules: [\n"))
	if err == nil {
		r.Close()
		t.Fatal("a .sops.yaml that does not parse was loaded")
	}
	if !strings.Contains(err.Error(), ".sops.yaml") {
		t.Errorf("error %q does not name .sops.yaml", err)
	}
}

// TestScrub_N1_FixedFolderName: an error naming the private copy's random folder reads the
// same for every load, so a reload that keeps failing logs it once (milestone 5 phase 3 review N1).
func TestScrub_N1_FixedFolderName(t *testing.T) {
	a, b := &Rules{dir: "/tmp/mintmark-sops-111"}, &Rules{dir: "/tmp/mintmark-sops-222"}
	ea := errors.New("could not read config file: open /tmp/mintmark-sops-111/.sops.yaml: permission denied")
	eb := errors.New("could not read config file: open /tmp/mintmark-sops-222/.sops.yaml: permission denied")
	if a.scrub(ea) != b.scrub(eb) || strings.Contains(a.scrub(ea), "mintmark-sops-") {
		t.Fatalf("scrubbed: %q, %q", a.scrub(ea), b.scrub(eb))
	}
}
