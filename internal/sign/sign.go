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
