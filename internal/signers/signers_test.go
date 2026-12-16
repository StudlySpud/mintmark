package signers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/sshsig"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

const nsList = `namespaces="mintmark-policy/v1,mintmark-sops/v1,mintmark-seal/v1,mintmark-accept/v1,mintmark-delete/v1,mintmark-seal-minted/v1"`

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestAdd_WritesEntryAndKeepsOtherLines: add appends the contract's entry form and keeps every
// other line, comments and odd spacing included, byte for byte (data-model.md
// `Operator key.Principal`, `Operator key.Namespaces`, `Operator key.KeyType`).
func TestAdd_WritesEntryAndKeepsOtherLines(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "operator_signers")
	existing := testkit.NewOperatorKey(t)
	before := "# operator keys, kept by hand\n\nspare  " + nsList + "   " + existing.PublicKey + "  offline spare\n"
	if err := os.WriteFile(p, []byte(before), 0o640); err != nil {
		t.Fatal(err)
	}

	sk := testkit.NewSKKey(t, testkit.SKEd25519)
	res, err := Add(p, sk.PublicKey()+" my-yubikey\n", "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Added || res.Fingerprint != sshsig.Fingerprint(sk.SSHPublicKey(t)) {
		t.Errorf("result %+v", res)
	}
	want := before + "operator " + nsList + " " + sk.PublicKey() + " my-yubikey\n"
	if got := readFile(t, p); got != want {
		t.Errorf("file:\n%s\nwant:\n%s", got, want)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, want the existing 0640 kept", fi.Mode().Perm())
	}

	// The same key again, with another comment: nothing changes.
	res, err = Add(p, sk.PublicKey()+" another comment", "")
	if err != nil || res.Added {
		t.Errorf("second add: %+v, %v", res, err)
	}
	if got := readFile(t, p); got != want {
		t.Errorf("second add changed the file:\n%s", got)
	}

	// Load parses what Add wrote, with the operator namespaces and the principal.
	ss, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	last := ss[len(ss)-1]
	if last.Principals[0] != "operator" || len(last.Namespaces) != 6 || last.PublicKey.Type() != testkit.SKEd25519 || last.Comment != "my-yubikey" {
		t.Errorf("entry %+v", last)
	}
}

// TestAdd_NewFileAndName: a new file is mode 0644; --name sets the principal; a bad name fails.
func TestAdd_NewFileAndName(t *testing.T) {
	p := filepath.Join(t.TempDir(), "operator_signers")
	k := testkit.NewOperatorKey(t)
	if _, err := Add(p, k.PublicKey, "alice.example"); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, p); got != "alice.example "+nsList+" "+k.PublicKey+"\n" {
		t.Errorf("file %q", got)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	for _, bad := range []string{"Alice", "-alice", "al ice", strings.Repeat("a", 64)} {
		if _, err := Add(filepath.Join(t.TempDir(), "s"), k.PublicKey, bad); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
}

// TestAdd_RefusesBadInputWithoutEchoingIt: private keys, two keys, options, unknown types and
// junk are refused; the error never contains the input (N2), and the file is not touched.
func TestAdd_RefusesBadInputWithoutEchoingIt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "operator_signers")
	k := testkit.NewOperatorKey(t)
	k2 := testkit.NewOperatorKey(t)
	secret := testkit.Canary("privkey")
	cases := map[string]string{
		"private key":       "-----BEGIN OPENSSH PRIVATE KEY-----\n" + secret + "\n-----END OPENSSH PRIVATE KEY-----\n",
		"private key words": "something PRIVATE KEY " + secret,
		"two lines":         k.PublicKey + "\n" + k2.PublicKey + "\n",
		"options":           `no-touch-required ` + k.PublicKey,
		"rsa":               "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 " + secret,
		"plain ecdsa":       "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY= " + secret,
		"junk":              secret,
		"empty":             "",
		"bad base64":        "ssh-ed25519 !!!" + secret,
		"type mismatch":     "sk-ssh-ed25519@openssh.com " + strings.Fields(k.PublicKey)[1] + " " + secret,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Add(p, in, "")
			if err == nil {
				t.Fatal("accepted")
			}
			testkit.CheckNoLeak(t, []byte(err.Error()))
			if strings.Contains(err.Error(), "AAAA") {
				t.Errorf("error echoes the input: %v", err)
			}
			if _, statErr := os.Stat(p); statErr == nil {
				t.Error("file written")
			}
		})
	}
}

// TestRemove: remove by fingerprint drops that key's every entry and keeps the rest byte for
// byte; an unknown fingerprint fails without writing.
func TestRemove(t *testing.T) {
	p := filepath.Join(t.TempDir(), "operator_signers")
	a, b := testkit.NewOperatorKey(t), testkit.NewOperatorKey(t)
	before := "# keys\noperator " + a.PublicKey + "\nspare  " + b.PublicKey + "  kept as is\nold " + a.PublicKey + "\n"
	if err := os.WriteFile(p, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Remove(p, a.Fingerprint(t)); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, p); got != "# keys\nspare  "+b.PublicKey+"  kept as is\n" {
		t.Errorf("file %q", got)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	err := Remove(p, a.Fingerprint(t))
	if err == nil || !strings.Contains(err.Error(), a.Fingerprint(t)) {
		t.Errorf("removing an absent key: %v", err)
	}
	// Removing the last key is allowed (revoking a compromised key must always work).
	if err := Remove(p, b.Fingerprint(t)); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, p); got != "# keys\n" {
		t.Errorf("file %q", got)
	}
}

// TestRejectedFileIsNeverRewritten: a file the parser rejects is never repaired (N3); the error
// names the line.
func TestRejectedFileIsNeverRewritten(t *testing.T) {
	p := filepath.Join(t.TempDir(), "operator_signers")
	k := testkit.NewOperatorKey(t)
	bad := "operator " + k.PublicKey + "\noperator ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7\n"
	if err := os.WriteFile(p, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Add(p, testkit.NewOperatorKey(t).PublicKey, ""); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("Add: %v", err)
	}
	if err := Remove(p, k.Fingerprint(t)); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("Remove: %v", err)
	}
	if got := readFile(t, p); got != bad {
		t.Error("rejected file was rewritten")
	}
}

// TestAtomicWrite: no temporary file is left behind, and a write into a read-only directory
// fails leaving the old file as it was.
func TestAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "operator_signers")
	if _, err := Add(p, testkit.NewOperatorKey(t).PublicKey, ""); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("directory holds %d entries, want only the file", len(entries))
	}
	before := readFile(t, p)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	if _, err := Add(p, testkit.NewOperatorKey(t).PublicKey, ""); err == nil {
		t.Error("write into a read-only directory succeeded")
	}
	if readFile(t, p) != before {
		t.Error("file changed")
	}
}

// TestOverlap: a key in both the minter's and the operator's signers is reported by fingerprint
// (invariant 7).
func TestOverlap(t *testing.T) {
	shared := testkit.NewOperatorKey(t)
	op := testkit.NewOperatorKey(t)
	_, minterPub := testkit.NewSigningKey(t)
	minter, err := sshsig.ParseAllowedSigners([]byte("mint-01 " + minterPub + "\nmint-02 " + shared.PublicKey + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	operator, err := sshsig.ParseOperatorSigners([]byte("operator " + op.PublicKey + "\noperator " + shared.PublicKey + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := Overlap(minter, operator)
	if len(got) != 1 || got[0] != shared.Fingerprint(t) {
		t.Errorf("Overlap = %v, want [%s]", got, shared.Fingerprint(t))
	}
	if got := Overlap(minter[:1], operator); len(got) != 0 {
		t.Errorf("Overlap = %v, want none", got)
	}
}

// TestNameFor_F85: the name written as sealed_by or accepted_by is the first principal of the
// signing key's entry; a key with no entry, or whose entry has no usable name, is refused.
func TestNameFor_F85(t *testing.T) {
	a, b, c := testkit.NewOperatorKey(t), testkit.NewOperatorKey(t), testkit.NewOperatorKey(t)
	ka, _, err := ParsePublicKey(a.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, _, _ := ParsePublicKey(b.PublicKey)
	kc, _, _ := ParsePublicKey(c.PublicKey)
	sigs, err := sshsig.ParseOperatorSigners([]byte(
		"# operators\nalice,alice-old " + nsList + " " + a.PublicKey + "\n" +
			"Bob_Smith " + b.PublicKey + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := NameFor(sigs, ka); err != nil || got != "alice" {
		t.Errorf("NameFor(a) = %q, %v; want alice", got, err)
	}
	if _, err := NameFor(sigs, kb); err == nil || !strings.Contains(err.Error(), "Bob_Smith") {
		t.Errorf("NameFor(b) should refuse a principal that is not a valid name, naming it: %v", err)
	}
	if _, err := NameFor(sigs, kc); err == nil || !strings.Contains(err.Error(), "no entry") {
		t.Errorf("NameFor(c) should refuse a key with no entry: %v", err)
	}
}
