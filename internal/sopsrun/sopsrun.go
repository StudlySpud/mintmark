// Package sopsrun runs sops for the operator commands, the only place Mintmark starts it
// (research R9, R13). Edit hands the operator's terminal to sops edit and captures nothing, so no
// decrypted value can reach Mintmark's output (N2); UpdateKeys runs sops updatekeys with its
// output captured, since it prints only paths and status. sops gets the environment unchanged
// and finds the age key itself: Mintmark names none of its key variables (invariant 2).
package sopsrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/StudlySpud/mintmark/internal/sopsfile"
)

// EditResult is what an edit did.
type EditResult int

const (
	// Changed: the file was written (or created) with new content.
	Changed EditResult = iota + 1
	// Unchanged: the editor changed nothing; sops left the file byte for byte (exit 200).
	Unchanged
)

// exitUnchanged is sops edit's exit status when the file was not changed (measured, research R9).
const exitUnchanged = 200

func args(sub, rel string, extra ...string) []string {
	format := sopsfile.FormatFor(rel)
	a := []string{"--disable-version-check", sub}
	a = append(a, extra...)
	return append(a, "--input-type", format, "--output-type", format, rel)
}

// Edit runs sops edit on rel, a path relative to the repository root dir, with standard input,
// output and error attached to this process's, as if the operator had typed it. A missing
// parent directory is created first (sops edit does not, research R9).
func Edit(ctx context.Context, dir, rel string) (EditResult, error) {
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, rel)), 0o755); err != nil {
		return 0, err
	}
	cmd := exec.CommandContext(ctx, "sops", args("edit", rel)...)
	cmd.Dir = dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return Changed, nil
	case errors.As(err, &exit) && exit.ExitCode() == exitUnchanged:
		return Unchanged, nil
	case errors.As(err, &exit):
		return 0, fmt.Errorf("sops edit %s failed with exit status %d; its message is above", rel, exit.ExitCode())
	}
	return 0, fmt.Errorf("could not run sops: %w", err)
}

// UpdateKeys runs sops updatekeys -y on rel, re-encrypting its data key to the recipients its
// .sops.yaml rule names now. Values are not touched. sops's output is captured; on failure it is
// returned with the exit status (it holds paths and status lines, never a value).
func UpdateKeys(ctx context.Context, dir, rel string) error {
	format := sopsfile.FormatFor(rel)
	cmd := exec.CommandContext(ctx, "sops", "--disable-version-check", "updatekeys", "-y", "--input-type", format, rel)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("sops updatekeys %s failed with exit status %d: %s", rel, exit.ExitCode(), strings.TrimSpace(lastLine(out)))
		}
		return fmt.Errorf("could not run sops: %w", err)
	}
	return nil
}

// lastLine returns the last non-empty line of out, which is where sops puts its error.
func lastLine(out []byte) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return lines[len(lines)-1]
}

// MaxDecrypted bounds one decrypted file: a dotenv secret file holds a few variables.
const MaxDecrypted = 1 << 20

// maxMessage caps sops's error text shown to the operator.
const maxMessage = 2 << 10

// Decrypt runs sops decrypt on data, the dotenv file rel (a path relative to the repository
// root dir) exactly as the caller verified it, given on standard input so that sops never reads
// the file again, and returns its plaintext (research R12). rel reaches sops only as
// --filename-override=<rel>, never as a bare argument. sops gets the environment unchanged, so it finds the
// host's age key itself (invariant 2). On failure sops's standard error is returned filtered to
// printable text and cut at 2 KiB, unless leaks says it holds a value read so far, or the
// partial output; then a fixed message replaces it (invariant 3).
func Decrypt(ctx context.Context, dir, rel string, data []byte, leaks func(msg string) bool) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "sops", "--disable-version-check", "decrypt",
		"--input-type", "dotenv", "--output-type", "dotenv", "--filename-override="+rel)
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(data)
	var out, stderr boundedBuffer
	out.max, stderr.max = MaxDecrypted, 64<<10
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	if err == nil && !out.over {
		return out.b, nil
	}
	msg := filterMessage(stderr.b)
	partial := out.b
	defer clear(partial)
	switch {
	case err == nil:
		return nil, fmt.Errorf("sops decrypt %s: the output is larger than %d KiB", rel, MaxDecrypted>>10)
	case msg == "" || leaks(msg) || containsLine(msg, partial):
		msg = "its message is not shown, as it may hold a value"
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return nil, fmt.Errorf("sops decrypt %s failed with exit status %d: %s", rel, exit.ExitCode(), msg)
	}
	return nil, fmt.Errorf("could not run sops: %w", err)
}

// boundedBuffer keeps at most max bytes and notes whether more came.
type boundedBuffer struct {
	b    []byte
	max  int
	over bool
}

func (w *boundedBuffer) Write(p []byte) (int, error) {
	room := w.max - len(w.b)
	if len(p) > room {
		w.over = true
		if room > 0 {
			w.b = append(w.b, p[:room]...)
		}
		return len(p), nil
	}
	w.b = append(w.b, p...)
	return len(p), nil
}

// filterMessage keeps printable text and line breaks as spaces, cut at maxMessage.
func filterMessage(b []byte) string {
	var s strings.Builder
	for _, r := range string(b) {
		if s.Len() >= maxMessage {
			s.WriteString("...")
			break
		}
		switch {
		case r == '\n' || r == '\t':
			s.WriteByte(' ')
		case r >= ' ' && r != 0x7f && !(r >= 0x80 && r < 0xa0) && r != 0xfffd:
			s.WriteRune(r)
		}
	}
	return strings.TrimSpace(s.String())
}

// containsLine reports whether msg holds a value from any line of plaintext.
func containsLine(msg string, plaintext []byte) bool {
	for _, l := range strings.Split(string(plaintext), "\n") {
		if _, v, ok := strings.Cut(l, "="); ok && len(v) >= 4 && strings.Contains(msg, v) {
			return true
		}
	}
	return false
}
