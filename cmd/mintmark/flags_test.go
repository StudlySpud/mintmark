package main

import (
	"strings"
	"testing"
)

// TestFlagErrors_N2_NeverEchoArguments: a usage error names a mistyped flag but never echoes an
// argument or a flag's value, which may be a pasted key, for every subcommand.
func TestFlagErrors_N2_NeverEchoArguments(t *testing.T) {
	const canary = "CanarySecretValue"
	for name, args := range map[string][]string{
		"private key as argument": {"operator-key", "add", "--data-dir", t.TempDir(), "-----BEGIN OPENSSH PRIVATE KEY-----" + canary},
		"dashed value":            {"sign", "--key", "x", "-" + canary},
		"repeated flag value":     {"policy", "check", "--repo", "a", "--repo=" + canary},
		"verify dashed argument":  {"verify", "-" + canary + " x"},
		"verify repeated value":   {"verify", "--base", "a", "--base=" + canary},
		"boolean value":           {"verify", "--json=" + canary},
	} {
		res := mm(t, args...)
		if res.code != exitCannotRun {
			t.Errorf("%s: exit %d, want %d", name, res.code, exitCannotRun)
		}
		if strings.Contains(res.all(), canary) {
			t.Errorf("%s: echoed the argument:\n%s", name, res.all())
		}
	}
	res := mm(t, "policy", "check", "--repoo", "x")
	wantOut(t, res, "mistyped flag", "flag provided but not defined: -repoo")
	res = mm(t, "verify", "--json", "--json")
	wantOut(t, res, "repeated boolean", "given more than once")
}
