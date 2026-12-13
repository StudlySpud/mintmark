package testkit

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// PTYResult is what a command run under a pseudo-terminal produced.
type PTYResult struct {
	// Transcript is everything written to the terminal, including the echo of the answers.
	Transcript []byte
	ExitCode   int
}

// RunPTY runs name with args in dir under a pseudo-terminal made by util-linux script -qec, so
// the command sees a terminal on its standard input, output and error, as it would when an
// operator types it (research R9, R15). answers is written to the terminal as typed input, for
// example "y\n" for a confirmation prompt. env is added to the tool environment (for EDITOR,
// SSH_AUTH_SOCK, SOPS_AGE_KEY_FILE and the like). The transcript is checked for canary values,
// so a test that runs sops edit with a fake value fails if that value ever reaches the terminal
// through Mintmark (N2); tests that expect sops itself to show a value check the transcript
// themselves with RunPTYNoLeakCheck.
func RunPTY(t testing.TB, dir string, env []string, answers string, name string, args ...string) PTYResult {
	t.Helper()
	res := RunPTYNoLeakCheck(t, dir, env, answers, name, args...)
	CheckNoLeak(t, res.Transcript)
	return res
}

// RunPTYNoLeakCheck is RunPTY without the canary check.
func RunPTYNoLeakCheck(t testing.TB, dir string, env []string, answers string, name string, args ...string) PTYResult {
	t.Helper()
	RequireTools(t)
	quoted := make([]string, 0, len(args)+1)
	for _, a := range append([]string{name}, args...) {
		quoted = append(quoted, shellQuote(a))
	}
	cmd := exec.Command("script", "-qec", strings.Join(quoted, " "), os.DevNull)
	cmd.Dir = dir
	cmd.Env = toolEnv(env)
	cmd.Stdin = strings.NewReader(answers)
	out, err := cmd.CombinedOutput()
	res := PTYResult{Transcript: out}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.ExitCode = exit.ExitCode()
	default:
		t.Fatalf("script: %v", err)
	}
	return res
}

// EditorScript writes an executable editor for EDITOR that replaces the file it is given with
// content, and returns its path. With content nil it leaves the file as it is, for an edit that
// changes nothing. The content is kept in a separate file, so it never appears on a command line.
func EditorScript(t testing.TB, content []byte) string {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "editor")
	body := "#!/bin/sh\nexit 0\n"
	if content != nil {
		data := filepath.Join(dir, "content")
		if err := os.WriteFile(data, content, 0o600); err != nil {
			t.Fatal(err)
		}
		body = "#!/bin/sh\ncat " + shellQuote(data) + " > \"$1\"\n"
	}
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return script
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
