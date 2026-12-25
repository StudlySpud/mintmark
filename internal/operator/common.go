// Package operator holds the operator commands' shared machinery and, story by story, the
// commands themselves: policy check, sign, seal, accept, edit, rekey, move (section 4.15,
// docs/reference/operator-commands.md). They run on the operator's
// workstation, never run a Git command that writes, and never handle a private key: signing goes
// through package sign (ssh-keygen) and decrypting or re-keying through package sopsrun (sops).
package operator

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/verify"
	"golang.org/x/term"
)

// Exit statuses (research R16): the same three as verify.
const (
	ExitOK        = 0
	ExitFailed    = 1
	ExitCannotRun = 2
)

// PolicyEnv names the environment variable the workstation commands read the policy path from
// when --policy is not given. verify never reads it (F38).
const PolicyEnv = "MINTMARK_POLICY"

// DefaultPolicy is the policy's path in the repository (F38).
const DefaultPolicy = ".mintmark/policy.yaml"

// IO is what a command reads and writes, so tests can drive it.
type IO struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	// IsTerminal reports whether standard input is a terminal a person can answer on.
	IsTerminal func() bool
	Getenv     func(string) string
}

// StdIO is the process's own standard streams and environment.
func StdIO() *IO {
	return &IO{
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
		IsTerminal: func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		Getenv:     os.Getenv,
	}
}

// Error is a command's failure with its exit status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

// CannotRun is an exit-2 error: bad arguments, no repository, a tool missing, an unreadable or
// unparseable input.
func CannotRun(format string, a ...any) *Error {
	return &Error{Code: ExitCannotRun, Msg: fmt.Sprintf(format, a...)}
}

// Failed is an exit-1 error: refused, a check failed, or the closing verify failed.
func Failed(format string, a ...any) *Error {
	return &Error{Code: ExitFailed, Msg: fmt.Sprintf(format, a...)}
}

// ExitCode is err's exit status: 0 for nil, its own for an *Error, 2 for anything else.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ExitCannotRun
}

// Repo checks that dir ("" for the current directory) is the top of a Git checkout and returns
// it as given.
func Repo(dir string) (string, error) {
	if dir == "" {
		dir = "."
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return "", CannotRun("%s is not a directory", dir)
	}
	top, err := gitread.TopLevel(dir)
	if err != nil {
		return "", CannotRun("%s is not a Git checkout", dir)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", CannotRun("cannot resolve %s", dir)
	}
	a, err1 := filepath.EvalSymlinks(abs)
	b, err2 := filepath.EvalSymlinks(top)
	if err1 != nil || err2 != nil {
		return "", CannotRun("cannot resolve %s", dir)
	}
	if a != b {
		return "", CannotRun("%s is inside the Git checkout %s, not its top: give --repo the top of the checkout", dir, top)
	}
	return dir, nil
}

// PolicyPath returns the policy a workstation command uses, --policy (flag), then
// MINTMARK_POLICY, then the repository's .mintmark/policy.yaml, and prints which (F38).
func PolicyPath(io *IO, repo, flag string) string {
	var p, from string
	switch {
	case flag != "":
		p, from = flag, "from --policy"
	case io.Getenv(PolicyEnv) != "":
		p, from = io.Getenv(PolicyEnv), "from "+PolicyEnv
	default:
		p, from = filepath.Join(repo, filepath.FromSlash(DefaultPolicy)), "the repository's"
	}
	fmt.Fprintf(io.Stdout, "policy: %s (%s)\n", p, from)
	return p
}

// ClosingVerify runs verify on the repository, without --base, prints its verdict and returns
// its exit status (section 4.15). When it fails after files were changed, it says so.
func ClosingVerify(io *IO, repo string, changed bool) int {
	fmt.Fprintln(io.Stdout, "\nmintmark verify:")
	v := verify.Run(verify.Options{Repo: repo})
	v.WriteText(io.Stdout, io.Stderr)
	for _, n := range v.Notes {
		fmt.Fprintln(io.Stdout, n)
	}
	code := v.ExitCode()
	switch {
	case code == ExitCannotRun && changed:
		fmt.Fprintln(io.Stderr, "The files listed above were changed, but verify could not run, so they are not checked yet: fix what it reports, then run mintmark verify before committing.")
		return ExitFailed
	case code != ExitOK && changed:
		fmt.Fprintln(io.Stderr, "The files listed above were changed, and verify now fails: fix what it reports before committing.")
		return ExitFailed
	}
	return code
}

// evalAbs is dir as an absolute path with symlinks resolved: the form repoRel and the pending
// re-key copies are keyed by.
func evalAbs(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// writeCommitted writes a file the repository holds, such as a seal or a signature: a new one with
// mode 0644, an existing one with the mode it has, so that a checkout shared through a group stays
// writable by it.
func writeCommitted(path string, data []byte) error {
	return signers.WriteAtomic(path, data, signers.KeptMode(path, 0o644))
}
