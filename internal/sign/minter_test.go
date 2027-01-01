//go:build linux

package sign

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// fakeKeygen puts an ssh-keygen script with the given body first on PATH.
func fakeKeygen(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh-keygen"), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestGenerateKey_R2: an ed25519 key with mode 0600 and its .pub, whose signatures ssh-keygen
// verifies under mintmark/v1; an existing key is never replaced.
func TestGenerateKey_R2(t *testing.T) {
	testkit.RequireTools(t)
	key := filepath.Join(t.TempDir(), "signing_key")
	if err := GenerateKey(context.Background(), key, "ed25519", "mint-01"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(key)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode %v, %v", fi.Mode(), err)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if fields := strings.Fields(string(pub)); len(fields) != 3 || fields[0] != "ssh-ed25519" || fields[2] != "mint-01" {
		t.Fatalf(".pub = %q", pub)
	}
	if fi, _ := os.Stat(key + ".pub"); fi.Mode().Perm() != 0o644 {
		t.Errorf(".pub mode %v", fi.Mode())
	}

	msg := []byte("mintmark/v1\nfile: x\n")
	sig, err := SignAs(context.Background(), key, "mintmark/v1", msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifies(t, strings.TrimSpace(string(pub)), msg, sig, "mintmark/v1"); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	if err := verifies(t, strings.TrimSpace(string(pub)), msg, sig, "mintmark-policy/v1"); err == nil {
		t.Fatal("signature verifies in another namespace")
	}

	before, _ := os.ReadFile(key + ".pub")
	if err := GenerateKey(context.Background(), key, "ed25519", "mint-01"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("existing key: %v", err)
	}
	if after, _ := os.ReadFile(key + ".pub"); string(after) != string(before) {
		t.Fatal("existing key replaced")
	}
}

// TestSignAs_ErrorsCaptured: ssh-keygen's message is in the error, and nothing reaches this
// process's standard error (the minter has no terminal; its stderr is not its log).
func TestSignAs_ErrorsCaptured(t *testing.T) {
	fakeKeygen(t, `echo "Load key \"$4\": invalid format" >&2; head -c 4096 /dev/zero | tr '\0' x >&2; exit 255`)
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = f
	_, err = SignAs(context.Background(), "/nonexistent/key", "mintmark/v1", []byte("m"))
	os.Stderr = saved
	if err == nil || !strings.Contains(err.Error(), "invalid format") {
		t.Fatalf("error %v does not carry ssh-keygen's message", err)
	}
	if len(err.Error()) > 1024 {
		t.Errorf("error carries %d bytes of stderr", len(err.Error()))
	}
	if fi, _ := f.Stat(); fi.Size() != 0 {
		t.Errorf("%d bytes written to the process's stderr", fi.Size())
	}

	fakeKeygen(t, `exit 0`)
	if _, err := SignAs(context.Background(), "/nonexistent/key", "mintmark/v1", []byte("m")); err == nil {
		t.Fatal("empty output accepted as a signature")
	}
}

// TestSignAs_HungStopped: a hung ssh-keygen is stopped by the context, and SignAs returns soon
// after, even though the child keeps its output open.
func TestSignAs_HungStopped(t *testing.T) {
	fakeKeygen(t, `sleep 30 & exec sleep 30`)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := SignAs(ctx, "/nonexistent/key", "mintmark/v1", []byte("m"))
	if err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("error %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("returned after %v", d)
	}
}

// TestSignAs_KeyNeverOpenedHere: with a stand-in ssh-keygen that does not read the key, signing
// and generating leave the key file unopened: Mintmark itself never opens a private key
// (invariant 2); only ssh-keygen does.
func TestSignAs_KeyNeverOpenedHere(t *testing.T) {
	key := filepath.Join(t.TempDir(), "signing_key")
	if err := os.WriteFile(key, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opens := testkit.WatchOpens(t, key)
	fakeKeygen(t, `cat >/dev/null; printf -- '-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n'`)
	if _, err := SignAs(context.Background(), key, "mintmark/v1", []byte("m")); err != nil {
		t.Fatal(err)
	}
	_ = GenerateKey(context.Background(), key, "ed25519", "mint-01") // refused: it exists
	if n := opens(); n != 0 {
		t.Fatalf("the private key was opened %d times", n)
	}
}
