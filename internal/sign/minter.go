package sign

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// The minter's own signing key (product spec 4.6, research R2). The minter runs ssh-keygen as
// the operator commands do, but with no terminal: ssh-keygen's standard input is empty, its
// standard error is captured into the returned error, and every run is bounded by the caller's
// context. The private key is named to ssh-keygen and never opened here (invariant 2).

// maxStderr bounds how much of ssh-keygen's standard error an error carries.
const maxStderr = 512

// waitDelay bounds the wait for ssh-keygen's pipes after its context ends.
const waitDelay = time.Second

// GenerateKey makes the minter's signing key at path, of keyType as ssh-keygen -t names it, with no
// passphrase and the given comment, by running ssh-keygen; ssh-keygen writes path (mode 0600) and path.pub. It refuses to
// replace a key that exists.
func GenerateKey(ctx context.Context, path, keyType, comment string) error {
	for _, p := range []string{path, path + ".pub"} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s already exists: not replacing a signing key", p)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	_, err := run(ctx, nil, "-q", "-t", keyType, "-N", "", "-C", comment, "-f", path)
	if err != nil {
		return fmt.Errorf("generating the signing key %s: %w", path, err)
	}
	if err := os.Chmod(path+".pub", 0o644); err != nil {
		return err
	}
	return nil
}

// SignAs signs msg in namespace with the private key at keyPath by running ssh-keygen -Y sign,
// msg on standard input, and returns the armored signature.
func SignAs(ctx context.Context, keyPath, namespace string, msg []byte) ([]byte, error) {
	out, err := run(ctx, msg, "-Y", "sign", "-f", keyPath, "-n", namespace)
	if err != nil {
		return nil, fmt.Errorf("signing with %s: %w", keyPath, err)
	}
	if !bytes.HasPrefix(out, []byte("-----BEGIN SSH SIGNATURE-----")) {
		return nil, errors.New("ssh-keygen -Y sign gave no signature")
	}
	return out, nil
}

// run runs ssh-keygen with args and stdin, returning its standard output; on failure the error
// carries the start of its standard error.
func run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "ssh-keygen", args...)
	cmd.WaitDelay = waitDelay
	// A minimal environment, with no agent socket, and a session of its own, so it has no
	// controlling terminal: a key with a passphrase fails at once rather than prompting
	// (Phase 2 review L1).
	cmd.Env = minimalEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout bytes.Buffer
	stderr := &capped{max: maxStderr}
	cmd.Stdout, cmd.Stderr = &stdout, stderr
	err := cmd.Run()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("ssh-keygen did not finish: %w", ctxErr)
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.b.String())
		if msg == "" {
			return nil, fmt.Errorf("ssh-keygen failed: %v", err)
		}
		return nil, fmt.Errorf("ssh-keygen failed: %v: %s", err, msg)
	}
	return stdout.Bytes(), nil
}

// minimalEnv is the environment the minter's ssh-keygen runs with: PATH and HOME only.
func minimalEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "HOME"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// capped keeps the first max bytes written to it and discards the rest.
type capped struct {
	b   bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); room > 0 {
		if len(p) > room {
			c.b.Write(p[:room])
		} else {
			c.b.Write(p)
		}
	}
	return len(p), nil
}
