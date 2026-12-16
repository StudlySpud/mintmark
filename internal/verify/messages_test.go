package verify

import (
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// expectFail asserts that a run failed the given check on the given path, with output that
// meets SC-004: the first line is "FAILED <check>: <path>", followed by a non-empty explanation,
// and the CRLF hint wherever line endings are the cause. Every failing test goes through here,
// so SC-004 is asserted on every failure path the tests reach.
func expectFail(t *testing.T, res testkit.Result, check, path string, mentions ...string) {
	t.Helper()
	if res.Code != 1 {
		t.Fatalf("exit %d, want 1\nstdout:\n%s\nstderr:\n%s", res.Code, res.Stdout, res.Stderr)
	}
	lines := strings.Split(strings.TrimSuffix(string(res.Stdout), "\n"), "\n")
	if want := "FAILED " + check + ": " + path; lines[0] != want {
		t.Fatalf("first line %q, want %q\n%s", lines[0], want, res.Stdout)
	}
	if len(lines) < 2 || !strings.HasPrefix(lines[1], "  ") || strings.TrimSpace(lines[1]) == "" {
		t.Errorf("no explanation after the FAILED line:\n%s", res.Stdout)
	}
	if check == CheckLineEndings && (!strings.Contains(string(res.Stdout), "*.env.sops -text") ||
		!strings.Contains(string(res.Stdout), "*.sig -text") || !strings.Contains(string(res.Stdout), ".mintmark/** -text")) {
		t.Errorf("line-endings failure without the .gitattributes fix:\n%s", res.Stdout)
	}
	for _, m := range mentions {
		if !strings.Contains(string(res.Stdout), m) {
			t.Errorf("output does not mention %q:\n%s", m, res.Stdout)
		}
	}
}

// expectOK asserts a successful run without --base.
// operatorSkippedLine is what verify prints when the repository has no operator signers, as
// milestone 2's fixtures do not (FR-013).
const operatorSkippedLine = "operator check skipped: no operator signers (.mintmark/operator_signers), so no seal or approval can be trusted\n"

func expectOK(t *testing.T, res testkit.Result, secretFiles int) {
	t.Helper()
	if res.Code != 0 {
		t.Fatalf("exit %d, want 0\nstdout:\n%s\nstderr:\n%s", res.Code, res.Stdout, res.Stderr)
	}
	want := operatorSkippedLine +
		"verified: " + plural(secretFiles, "secret file") + ", " + plural(secretFiles, "receipt") + "\n" +
		"rotation check skipped: no --base given, so history was not compared\n"
	if string(res.Stdout) != want {
		t.Errorf("stdout:\n%s\nwant:\n%s", res.Stdout, want)
	}
}

// expectCannotRun asserts exit 2 with a message on stderr containing msg.
func expectCannotRun(t *testing.T, res testkit.Result, msg string) {
	t.Helper()
	if res.Code != 2 {
		t.Fatalf("exit %d, want 2\nstdout:\n%s\nstderr:\n%s", res.Code, res.Stdout, res.Stderr)
	}
	if !strings.Contains(string(res.Stderr), msg) {
		t.Errorf("stderr does not contain %q:\n%s", msg, res.Stderr)
	}
}
