package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// FR-001, contracts/version.md: text form, both spellings, exit 0.
func TestVersion_FR001_Text(t *testing.T) {
	dir := t.TempDir()
	want := regexp.MustCompile(`(?m)\Amintmark \S+\ncommit  \S+( \(modified\))?\nbuilt   \S+\ngo      go\S+ [a-z0-9]+/[a-z0-9]+\n\z`)
	for _, args := range [][]string{{"version"}, {"--version"}} {
		res := testkit.Run(t, dir, args...)
		if res.Code != 0 {
			t.Fatalf("%v: exit %d, stderr %s", args, res.Code, res.Stderr)
		}
		if !want.Match(res.Stdout) {
			t.Fatalf("%v: output does not match the contract:\n%s", args, res.Stdout)
		}
		if strings.Contains(string(res.Stdout), "(devel)") {
			t.Fatalf("%v: Go's placeholder leaked into the output:\n%s", args, res.Stdout)
		}
	}
}

// FR-001: --json is one object with the contract's fields.
func TestVersion_FR001_JSON(t *testing.T) {
	res := testkit.Run(t, t.TempDir(), "version", "--json")
	if res.Code != 0 {
		t.Fatalf("exit %d: %s", res.Code, res.Stderr)
	}
	var got map[string]any
	if err := json.Unmarshal(res.Stdout, &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, res.Stdout)
	}
	for _, k := range []string{"version", "commit", "dirty", "date", "go", "platform"} {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %q in %s", k, res.Stdout)
		}
	}
	if len(got) != 6 {
		t.Errorf("unexpected fields in %s", res.Stdout)
	}
}

// contracts/version.md: extra arguments are a usage error; --version takes nothing else.
func TestVersion_FR001_ExtraArgs(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{{"version", "extra"}, {"--version", "--json"}, {"--version", "x"}, {"version", "--nope"}} {
		if res := testkit.Run(t, dir, args...); res.Code != 2 {
			t.Errorf("%v: exit %d, want 2", args, res.Code)
		}
	}
}
