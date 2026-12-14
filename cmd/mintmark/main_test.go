package main

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

func TestRun_NoCommandIsUsageError(t *testing.T) {
	var out, errOut bytes.Buffer
	if got := run(nil, &out, &errOut); got != exitCannotRun {
		t.Fatalf("exit = %d, want %d", got, exitCannotRun)
	}
	if !strings.Contains(errOut.String(), "usage:") {
		t.Fatalf("stderr = %q, want usage", errOut.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", out.String())
	}
}

func TestRun_UnknownCommandIsUsageError(t *testing.T) {
	var out, errOut bytes.Buffer
	if got := run([]string{"no-such-command"}, &out, &errOut); got != exitCannotRun {
		t.Fatalf("exit = %d, want %d", got, exitCannotRun)
	}
	if !strings.Contains(errOut.String(), `unknown command "no-such-command"`) {
		t.Fatalf("stderr = %q, want the unknown command named", errOut.String())
	}
}

// TestMain_N23_NoSubcommandStartsNothing: US4 scenario 7, N23. The built binary run with no
// subcommand prints help naming serve, exits 2 at once, and so starts no server.
func TestMain_N23_NoSubcommandStartsNothing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, testkit.Binary(t))
	cmd.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatal("mintmark with no subcommand was still running after 5 s")
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != exitCannotRun {
		t.Fatalf("exit %v, want %d", err, exitCannotRun)
	}
	if !strings.Contains(stderr.String(), "serve") || !strings.Contains(stderr.String(), "nothing starts") || stdout.Len() != 0 {
		t.Errorf("help:\n%s%s", stdout.String(), stderr.String())
	}
}
