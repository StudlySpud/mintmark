package main

import (
	"bytes"
	"strings"
	"testing"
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
