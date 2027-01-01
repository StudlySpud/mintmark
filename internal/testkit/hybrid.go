package testkit

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// HybridKeyType is the post-quantum signing key type of issue #64: ML-DSA-44 and Ed25519.
const HybridKeyType = "ssh-mldsa44-ed25519"

// hybridKeygen is what scripts/install-tools.sh calls the ssh-keygen of OpenSSH 10.6 it installs,
// for the tests only, where the system's own is older.
const hybridKeygen = "ssh-keygen-pq"

var (
	hybridOnce sync.Once
	hybridDir  string // holds ssh-keygen; empty: the system's own will do
	hybridErr  string
)

// HybridKeygenPath returns a PATH whose ssh-keygen can make and check HybridKeyType keys: a real
// OpenSSH 10.6 or later, never a stand-in. Without one the test fails, as for any missing tool.
func HybridKeygenPath(t testing.TB) string {
	t.Helper()
	hybridOnce.Do(findHybridKeygen)
	if hybridErr != "" {
		t.Fatalf("%s: run scripts/install-tools.sh", hybridErr)
	}
	if hybridDir == "" {
		return os.Getenv("PATH")
	}
	return hybridDir + string(os.PathListSeparator) + os.Getenv("PATH")
}

// UseHybridKeygen puts that ssh-keygen first on this test's PATH.
func UseHybridKeygen(t testing.TB) {
	t.Helper()
	t.Setenv("PATH", HybridKeygenPath(t))
}

func findHybridKeygen() {
	makes := func(keygen string) bool {
		dir, err := os.MkdirTemp("", "mintmark-keygen-*")
		if err != nil {
			return false
		}
		defer os.RemoveAll(dir)
		return exec.Command(keygen, "-q", "-t", "mldsa44-ed25519", "-N", "", "-f", filepath.Join(dir, "k")).Run() == nil
	}
	if makes("ssh-keygen") {
		return
	}
	p, err := exec.LookPath(hybridKeygen)
	if err != nil || !makes(p) {
		hybridErr = "no ssh-keygen that makes " + HybridKeyType + " keys (OpenSSH 10.6 or later)"
		return
	}
	// ssh-keygen-pq under its real name, in a folder of its own. It outlives this process, as the
	// built test binary's folder does; it holds one link.
	dir, err := os.MkdirTemp("", "mintmark-keygen-pq-*")
	if err == nil {
		err = os.Symlink(p, filepath.Join(dir, "ssh-keygen"))
	}
	if err != nil {
		hybridErr = err.Error()
		return
	}
	hybridDir = dir
}

// NewHybridKey makes a throwaway HybridKeyType key with ssh-keygen, as an operator's or a minter's:
// Sign and Mint work with it once UseHybridKeygen has been called, which it does.
func NewHybridKey(t testing.TB, comment string) OperatorKey {
	t.Helper()
	UseHybridKeygen(t)
	priv := filepath.Join(t.TempDir(), "id_hybrid")
	run(t, "", nil, nil, "ssh-keygen", "-q", "-t", "mldsa44-ed25519", "-N", "", "-C", comment, "-f", priv)
	pub, err := os.ReadFile(priv + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return OperatorKey{Private: priv, Public: priv + ".pub", PublicKey: strings.TrimSpace(string(pub))}
}
