package testkit

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// OperatorKey is a throwaway operator SSH key. Private is the private key's path, which is only
// ever passed to ssh-keygen or ssh-add, never read (research R13); Public is its ".pub" file and
// PublicKey that file's line ("ssh-ed25519 AAAA... comment").
type OperatorKey struct {
	Private   string
	Public    string
	PublicKey string
}

// NewOperatorKey makes a throwaway ed25519 operator key with ssh-keygen. The comment is
// "operator-test", so tests can tell an operator key from a minter key in output.
func NewOperatorKey(t testing.TB) OperatorKey {
	t.Helper()
	RequireTools(t)
	priv := filepath.Join(t.TempDir(), "id_operator")
	run(t, "", nil, nil, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "operator-test", "-f", priv)
	pub, err := os.ReadFile(priv + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return OperatorKey{Private: priv, Public: priv + ".pub", PublicKey: strings.TrimSpace(string(pub))}
}

// Fingerprint returns the key's fingerprint exactly as ssh-keygen -l prints it
// ("SHA256:<unpadded base64>").
func (k OperatorKey) Fingerprint(t testing.TB) string {
	t.Helper()
	return Fingerprint(t, k.Public)
}

// Fingerprint returns the fingerprint of the public key in pubFile, as ssh-keygen -l prints it.
func Fingerprint(t testing.TB, pubFile string) string {
	t.Helper()
	out := strings.Fields(string(run(t, "", nil, nil, "ssh-keygen", "-l", "-E", "sha256", "-f", pubFile)))
	if len(out) < 2 || !strings.HasPrefix(out[1], "SHA256:") {
		t.Fatalf("ssh-keygen -l %s: unexpected output %q", pubFile, strings.Join(out, " "))
	}
	return out[1]
}

// NewAgent starts an ssh-agent for the test with the given keys loaded and returns the
// environment entries that point a command at it (SSH_AUTH_SOCK). The agent is stopped when the
// test ends. Keys reach the agent through ssh-add, which reads the private key file itself.
func NewAgent(t testing.TB, keys ...OperatorKey) []string {
	t.Helper()
	RequireTools(t)
	// A short directory: a Unix socket path is limited to about 100 bytes, and t.TempDir()
	// paths can be longer.
	dir, err := os.MkdirTemp("", "mmagent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	agent := exec.Command("ssh-agent", "-D", "-a", sock)
	agent.Env = toolEnv(nil)
	if err := agent.Start(); err != nil {
		t.Fatalf("ssh-agent: %v", err)
	}
	t.Cleanup(func() {
		_ = agent.Process.Kill()
		_ = agent.Wait()
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ssh-agent did not create its socket")
		}
		time.Sleep(10 * time.Millisecond)
	}
	env := []string{"SSH_AUTH_SOCK=" + sock}
	for _, k := range keys {
		run(t, "", env, nil, "ssh-add", "-q", k.Private)
	}
	return env
}
