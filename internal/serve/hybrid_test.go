package serve_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// Issue #64: which type of signing key a minter makes, and which it takes.

// TestServe_64_GeneratesPostQuantumByDefault: FR-002. With no setting a new minter's key is
// ssh-mldsa44-ed25519; signing_key_type: ed25519 makes an Ed25519 one.
func TestServe_64_GeneratesPostQuantumByDefault(t *testing.T) {
	for setting, want := range map[string]string{
		"":                                    testkit.HybridKeyType + " ",
		"signing_key_type: mldsa44-ed25519\n": testkit.HybridKeyType + " ",
		"signing_key_type: ed25519\n":         "ssh-ed25519 ",
	} {
		f := newFixture(t)
		f.config += setting
		if k := getSigningKey(t, f.start()); !strings.HasPrefix(k.PublicKey, want) {
			t.Errorf("%q made %.40s..., want a %skey", setting, k.PublicKey, want)
		}
	}
}

// TestServe_64_ExistingKeyKept: FR-003. A minter upgraded with its Ed25519 key in the data
// directory keeps it, byte for byte, under the new default and with the type set.
func TestServe_64_ExistingKeyKept(t *testing.T) {
	f := newFixture(t)
	key, pub := testkit.NewSigningKey(t)
	at := filepath.Join(f.data, "signing_key")
	for from, to := range map[string]string{key: at, key + ".pub": at + ".pub"} {
		if err := os.WriteFile(to, mustRead(t, from), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plain := f.config
	for _, setting := range []string{"", "signing_key_type: mldsa44-ed25519\n"} {
		f.config = plain + setting
		m := f.start()
		if k := getSigningKey(t, m); k.PublicKey != pubOnly(pub) || len(logLines(t, m, "signing_key_generated")) != 0 {
			t.Errorf("%q: serves %.40s..., want the existing %s", setting, k.PublicKey, pub)
		}
		m.Stop()
		if string(mustRead(t, at)) != string(mustRead(t, key)) {
			t.Errorf("%q: the key file changed", setting)
		}
	}
}

// TestServe_64_SuppliedPostQuantumKey: FR-004. signing_key_file may name a post-quantum key.
func TestServe_64_SuppliedPostQuantumKey(t *testing.T) {
	f := newFixture(t)
	key := testkit.NewHybridKey(t, "mint-01")
	f.config += "signing_key_file: " + key.Private + "\n"
	if k := getSigningKey(t, f.start()); k.PublicKey != pubOnly(key.PublicKey) {
		t.Errorf("served %.40s..., want the supplied key", k.PublicKey)
	}
}

// TestServe_64_OldSSHKeygen: FR-005. Where ssh-keygen is too old for the default type, the minter
// stops, says what to do, and leaves no key behind; set to ed25519, it starts.
func TestServe_64_OldSSHKeygen(t *testing.T) {
	f := newFixture(t)
	real, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	// What OpenSSH before 10.6 answers to the type, whatever this machine's own version is.
	bin := t.TempDir()
	old := "#!/bin/sh\ncase \"$*\" in *mldsa44*) echo 'unknown key type mldsa44-ed25519' >&2; exit 255 ;; esac\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh-keygen"), []byte(old), 0o755); err != nil {
		t.Fatal(err)
	}
	f.env = append(f.env, "PATH="+bin+":"+os.Getenv("PATH"))
	code, out := waitExit(t, f.opts())
	if code != 1 || !strings.Contains(out, "needs OpenSSH 10.6 or later") || !strings.Contains(out, "signing_key_type: ed25519") {
		t.Errorf("exit %d, want 1 saying what to do:\n%s", code, out)
	}
	if left, _ := filepath.Glob(filepath.Join(f.data, "signing_key*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	f.config += "signing_key_type: ed25519\n"
	if k := getSigningKey(t, f.start()); !strings.HasPrefix(k.PublicKey, "ssh-ed25519 ") {
		t.Errorf("made %.40s...", k.PublicKey)
	}
}
