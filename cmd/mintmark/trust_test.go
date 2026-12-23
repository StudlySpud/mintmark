package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestTrust_US6_4_AddOperator: scenario 4. trust add-operator shows the key's type and
// fingerprint, asks, adds the key once for the operator namespaces only, and a second run changes
// nothing.
func TestTrust_US6_4_AddOperator(t *testing.T) {
	out := filepath.Join(t.TempDir(), "operator_signers")
	k := testkit.NewOperatorKey(t)
	fp := k.Fingerprint(t)

	// Without --yes and with no terminal to ask on, nothing is added.
	res := mm(t, "trust", "add-operator", "--out", out, k.PublicKey)
	wantOut(t, res, "no terminal", "ssh-ed25519", fp)
	if res.code == exitOK {
		t.Fatalf("added without confirmation:\n%s", res.all())
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("the file was written without confirmation")
	}

	res = mm(t, "trust", "add-operator", "--out", out, "--name", "alice", "--yes", k.PublicKey)
	wantCode(t, res, exitOK, "add")
	wantOut(t, res, "add", "operator key: ssh-ed25519 "+fp+", named alice", "added")
	first, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(first))
	if strings.Count(line, "\n") != 0 || !strings.HasPrefix(line, "alice ") {
		t.Fatalf("entry = %q", line)
	}
	for _, ns := range []string{testkit.NSPolicy, testkit.NSSops, testkit.NSSeal, testkit.NSAccept} {
		if !strings.Contains(line, ns) {
			t.Errorf("entry lacks %s: %q", ns, line)
		}
	}
	if strings.Contains(line, `"mintmark/v1"`) || strings.Contains(line, "mintmark/v1,") || strings.Contains(line, ",mintmark/v1\"") {
		t.Errorf("entry allows the minter's namespace: %q", line)
	}

	// The entry is usable: a seal signed by k verifies against it under alice.
	r := testkit.NewRepo(t)
	r.WriteFile("m", []byte("message\n"))
	testkit.SignFile(t, r, "m", k.Signer(), testkit.NSSeal)
	if err := sshVerifyFile(t, out, "alice", testkit.NSSeal, r.Path("m"), r.Path("m.sig")); err != nil {
		t.Errorf("a seal signature does not verify against the added entry: %v", err)
	}
	testkit.SignFile(t, r, "m", k.Signer(), "mintmark/v1")
	if sshVerifyFile(t, out, "alice", "mintmark/v1", r.Path("m"), r.Path("m.sig")) == nil {
		t.Error("the operator key verifies as a minter key")
	}

	res = mm(t, "trust", "add-operator", "--out", out, "--yes", k.PublicKey)
	wantCode(t, res, exitOK, "add again")
	wantOut(t, res, "add again", "already trusted", "nothing changed")
	if again, _ := os.ReadFile(out); string(again) != string(first) {
		t.Error("adding the same key again changed the file")
	}
}

// TestTrust_MakesMintmarkFolder: in a repository with no .mintmark yet, the first operator key
// makes it, once confirmed; below the top, or for any other missing folder, it says what to do.
func TestTrust_MakesMintmarkFolder(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	r := testkit.NewRepo(t)
	out := r.Path(".mintmark/operator_signers")
	os.RemoveAll(filepath.Dir(out))

	res := mm(t, "trust", "add-operator", "--out", out, k.PublicKey) // no terminal to confirm on
	if _, err := os.Stat(filepath.Dir(out)); res.code == exitOK || err == nil {
		t.Fatalf("made the folder without confirmation: %v\n%s", err, res.all())
	}
	wantCode(t, mm(t, "trust", "add-operator", "--out", out, "--yes", k.PublicKey), exitOK, "first key")
	if _, err := os.Stat(out); err != nil {
		t.Error(err)
	}

	sub := filepath.Join(r.Dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	res = mm(t, "trust", "add-operator", "--out", filepath.Join(sub, ".mintmark", "operator_signers"), "--yes", k.PublicKey)
	wantCode(t, res, exitCannotRun, "below the top")
	wantOut(t, res, "below the top", "top of your repository")
	res = mm(t, "trust", "add-operator", "--out", filepath.Join(sub, "etc", "operator_signers"), "--yes", k.PublicKey)
	wantCode(t, res, exitCannotRun, "another folder")
	wantOut(t, res, "another folder", "mkdir -p")
}

// TestTrust_Usage: refusals that change nothing and never echo a private key.
func TestTrust_Usage(t *testing.T) {
	out := filepath.Join(t.TempDir(), "operator_signers")
	k := testkit.NewOperatorKey(t)
	priv, err := os.ReadFile(k.Private)
	if err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no subcommand": {"trust"},
		"no key":        {"trust", "add-operator", "--out", out},
		"no out":        {"trust", "add-operator", k.PublicKey},
		"no directory":  {"trust", "add-operator", "--out", filepath.Join(out, "x", "y"), k.PublicKey},
		"private key":   {"trust", "add-operator", "--out", out, "--yes", string(priv)},
		"bad name":      {"trust", "add-operator", "--out", out, "--name", "a b", "--yes", k.PublicKey},
	} {
		res := mm(t, args...)
		if res.code == exitOK {
			t.Errorf("%s: exit 0:\n%s", name, res.all())
		}
		if strings.Contains(res.all(), "PRIVATE KEY") || strings.Contains(res.all(), strings.Split(string(priv), "\n")[1]) {
			t.Errorf("%s: echoes the private key:\n%s", name, res.all())
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a refused run wrote the file")
	}

	// A private key is refused (exit 1) by both commands that take a public key line.
	wantCode(t, mm(t, "trust", "add-operator", "--out", out, "--yes", "--", string(priv)), exitFailed, "trust add-operator, private key")
	wantCode(t, mm(t, "operator-key", "add", "--data-dir", t.TempDir(), "--", string(priv)), exitFailed, "operator-key add, private key")
}

// sshVerifyFile checks sigFile over file with ssh-keygen -Y verify against an allowed-signers file.
func sshVerifyFile(t *testing.T, allowed, principal, namespace, file, sigFile string) error {
	t.Helper()
	return sshVerifyAllowed(t, allowed, principal, namespace, file, sigFile)
}
