package sign

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
	"golang.org/x/crypto/ssh"
)

// verifies checks sig over msg with ssh-keygen -Y verify for the key's public line.
func verifies(t *testing.T, pub string, msg, sig []byte, ns string) error {
	t.Helper()
	dir := t.TempDir()
	allowed, sigFile := filepath.Join(dir, "allowed"), filepath.Join(dir, "sig")
	if err := os.WriteFile(allowed, []byte("operator "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigFile, sig, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "operator", "-n", ns, "-s", sigFile)
	cmd.Stdin = strings.NewReader(string(msg))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return errors.New(string(out))
	}
	return nil
}

// TestSign_R1_KeyFileAndAgent: signing with a private key file, and with only the public key
// named and the key in ssh-agent, gives signatures ssh-keygen verifies under the namespace.
func TestSign_R1_KeyFileAndAgent(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	msg := []byte("mintmark-seal/v1\ncontent_sha256: x\n")

	t.Setenv("SSH_AUTH_SOCK", "")
	sig, err := Sign(context.Background(), k.Private, "mintmark-seal/v1", msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifies(t, k.PublicKey, msg, sig, "mintmark-seal/v1"); err != nil {
		t.Errorf("key-file signature does not verify: %v", err)
	}
	if verifies(t, k.PublicKey, msg, sig, "mintmark-policy/v1") == nil {
		t.Error("signature verifies under another namespace")
	}

	agent := testkit.NewAgent(t, k)
	t.Setenv("SSH_AUTH_SOCK", strings.TrimPrefix(agent[0], "SSH_AUTH_SOCK="))
	sig, err = Sign(context.Background(), k.Public, "mintmark-policy/v1", msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifies(t, k.PublicKey, msg, sig, "mintmark-policy/v1"); err != nil {
		t.Errorf("agent signature does not verify: %v", err)
	}
}

// TestKey_R1_FlagThenEnvironment: --key wins, then MINTMARK_OPERATOR_KEY; with neither, a
// "could not run" error that says how to name the key.
func TestKey_R1_FlagThenEnvironment(t *testing.T) {
	t.Setenv(KeyEnv, "/from/env.pub")
	if k, err := Key("/from/flag.pub"); err != nil || k != "/from/flag.pub" {
		t.Errorf("Key(flag) = %q, %v", k, err)
	}
	if k, err := Key(""); err != nil || k != "/from/env.pub" {
		t.Errorf("Key(\"\") = %q, %v", k, err)
	}
	t.Setenv(KeyEnv, "")
	_, err := Key("")
	if !errors.Is(err, ErrNoKey) || !strings.Contains(err.Error(), "--key") || !strings.Contains(err.Error(), KeyEnv) {
		t.Errorf("no key: %v", err)
	}
}

// TestSign_FailureNamesNoInput: a failing ssh-keygen (here, a missing key) gives an error with
// its exit status and the key path, never the message being signed.
func TestSign_FailureNamesNoInput(t *testing.T) {
	v := testkit.Canary("signed")
	_, err := Sign(context.Background(), filepath.Join(t.TempDir(), "missing"), "mintmark-seal/v1", []byte(v))
	if err == nil {
		t.Fatal("signing with a missing key succeeded")
	}
	testkit.CheckNoLeak(t, []byte(err.Error()))
	if !strings.Contains(err.Error(), "ssh-keygen") {
		t.Errorf("error does not name ssh-keygen: %v", err)
	}
}

// TestPublicKey_FR018a: the signing key's public half comes from a named .pub, from the .pub
// beside a private key, or else from ssh-keygen -y, which reads the private key itself.
func TestPublicKey_FR018a(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	want := strings.Join(strings.Fields(k.PublicKey)[:2], " ")
	check := func(name, key string) {
		t.Helper()
		got, err := PublicKey(context.Background(), key)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(got))); line != want {
			t.Errorf("%s: got %s, want %s", name, line, want)
		}
	}
	check("named .pub", k.Public)
	check(".pub beside", k.Private)
	if err := os.Remove(k.Public); err != nil {
		t.Fatal(err)
	}
	check("ssh-keygen -y", k.Private)

	bad := filepath.Join(t.TempDir(), "id.pub")
	if err := os.WriteFile(bad, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAfake\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PublicKey(context.Background(), bad); err == nil || strings.Contains(err.Error(), "AAAAfake") {
		t.Errorf("a private key in a .pub must be refused without echoing it: %v", err)
	}
	if _, err := PublicKey(context.Background(), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing key must be refused")
	}
}
