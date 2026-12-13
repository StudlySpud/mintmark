// Package sign makes every operator signature Mintmark writes (seals, approvals, the policy and
// .sops.yaml) by running ssh-keygen -Y sign with the signed bytes on standard input (research
// R1). The key is named, never opened: ssh-keygen reads it, asks for its passphrase or a
// security-key touch on the terminal, or uses ssh-agent when the name is a public key file
// (invariant 2). This is the only package that reads MINTMARK_OPERATOR_KEY.
package sign

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/crypto/ssh"
)

// KeyEnv names the environment variable that names the operator key when --key is not given.
const KeyEnv = "MINTMARK_OPERATOR_KEY"

// ErrNoKey is returned by Key when no key is named.
var ErrNoKey = errors.New("no operator key named")

// Key returns the operator key to sign with: flag if given, else MINTMARK_OPERATOR_KEY. It is a
// path passed to ssh-keygen, which may name the private key or, with the key in ssh-agent or on
// a security key, the public key file.
func Key(flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	if k := os.Getenv(KeyEnv); k != "" {
		return k, nil
	}
	return "", fmt.Errorf("%w: give --key <file> or set %s (the key's .pub file works when the key is in ssh-agent or on a security key)", ErrNoKey, KeyEnv)
}

// Sign signs message in namespace with ssh-keygen -Y sign -f key and returns the armored
// signature. ssh-keygen's standard error goes to this process's, so its prompts (passphrase,
// "Confirm user presence") reach the operator's terminal.
func Sign(ctx context.Context, key, namespace string, message []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "ssh-keygen", "-Y", "sign", "-f", key, "-n", namespace)
	cmd.Stdin = bytes.NewReader(message)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("ssh-keygen -Y sign with %s failed (%v); its message is above", key, err)
	}
	return out, nil
}

// PublicKey returns the public half of the operator key named key, to find its operator name
// (FR-018a, F85). It reads key itself when key is a .pub file, else the .pub beside it, else
// asks ssh-keygen -y -f key, which reads the private key (and asks for its passphrase on the
// terminal) so Mintmark never does (invariant 2). Only a single public key line is accepted;
// anything else is refused without echoing it.
func PublicKey(ctx context.Context, key string) (ssh.PublicKey, error) {
	var line []byte
	switch {
	case strings.HasSuffix(key, ".pub"):
		b, err := os.ReadFile(key)
		if err != nil {
			return nil, fmt.Errorf("reading the public key %s: %w", key, err)
		}
		line = b
	default:
		if b, err := os.ReadFile(key + ".pub"); err == nil {
			key, line = key+".pub", b
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("reading the public key %s.pub: %w", key, err)
		}
		if _, err := os.Stat(key); err != nil {
			return nil, fmt.Errorf("operator key %s: %w", key, err)
		}
		cmd := exec.CommandContext(ctx, "ssh-keygen", "-y", "-f", key)
		cmd.Stdin = os.Stdin
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("ssh-keygen -y -f %s could not give the public key (%v); its message is above", key, err)
		}
		line = out
	}
	text := strings.TrimSpace(string(line))
	if strings.Contains(text, "PRIVATE KEY") || strings.Contains(text, "\n") {
		return nil, fmt.Errorf("%s is not a single public key line: give the key's .pub file", key)
	}
	pk, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%s is not a public key line: give the key's .pub file", key)
	}
	return pk, nil
}
