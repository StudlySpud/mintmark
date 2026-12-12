package sshsig

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

const ns = "mintmark/v1"

// verifyBoth runs Verify and ssh-keygen -Y verify on the same inputs and returns both results.
func verifyBoth(t *testing.T, allowed string, message, armored []byte, principal string, at time.Time) (ours error, theirs error) {
	t.Helper()
	signers, err := ParseAllowedSigners([]byte(allowed))
	if err != nil {
		t.Fatal(err)
	}
	blob, err := Unarmor(armored)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ParseSignature(blob)
	if err != nil {
		t.Fatal(err)
	}
	_, ours = Verify(message, sig, ns, principal, at, signers)

	dir := t.TempDir()
	for name, data := range map[string][]byte{"allowed": []byte(allowed), "sig": armored} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", filepath.Join(dir, "allowed"),
		"-I", principal, "-n", ns, "-s", filepath.Join(dir, "sig"),
		"-O", "verify-time="+at.UTC().Format("20060102150405")+"Z")
	cmd.Stdin = strings.NewReader(string(message))
	theirs = cmd.Run()
	return ours, theirs
}

func TestVerify_R4_AgreesWithSSHKeygen(t *testing.T) {
	key, pub := testkit.NewSigningKey(t)
	_, other := testkit.NewSigningKey(t)
	msg := []byte("mintmark/v1\nname: MYAPP_JWT_SECRET\n")
	sig := testkit.Sign(t, key, msg, ns, "")
	at := time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC)

	cases := []struct {
		name      string
		allowed   string
		message   []byte
		sig       []byte
		principal string
		ok        bool
	}{
		{"valid", "mint-01 " + pub, msg, sig, "mint-01", true},
		{"valid, several principals", "mint-old,mint-01 " + pub, msg, sig, "mint-01", true},
		{"valid, namespaces option", testkit.AllowedSigner("mint-01", pub), msg, sig, "mint-01", true},
		{"valid, second entry for the key", "mint-02 " + pub + "\nmint-01 " + pub, msg, sig, "mint-01", true},
		{"message changed by one byte", "mint-01 " + pub, append([]byte{}, append(msg[:len(msg)-2:len(msg)-2], 'X', '\n')...), sig, "mint-01", false},
		{"wrong namespace", "mint-01 " + pub, msg, testkit.Sign(t, key, msg, "file", ""), "mint-01", false},
		{"key not listed", "mint-01 " + other, msg, sig, "mint-01", false},
		{"F84 principal not listed", "mint-02 " + pub, msg, sig, "mint-01", false},
		{"namespaces excludes mintmark/v1", `mint-01 namespaces="file" ` + pub, msg, sig, "mint-01", false},
		{"not yet valid", `mint-01 valid-after="20261204Z" ` + pub, msg, sig, "mint-01", false},
		{"no longer valid", `mint-01 valid-before="20261202Z" ` + pub, msg, sig, "mint-01", false},
		{"valid-after equals minted_at", `mint-01 valid-after="20261203040506Z" ` + pub, msg, sig, "mint-01", true},
		{"valid-before equals minted_at", `mint-01 valid-before="20261203040506Z" ` + pub, msg, sig, "mint-01", true},
		{"valid-after one second later", `mint-01 valid-after="20261203040507Z" ` + pub, msg, sig, "mint-01", false},
		{"valid-before one second earlier", `mint-01 valid-before="20261203040505Z" ` + pub, msg, sig, "mint-01", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ours, theirs := verifyBoth(t, c.allowed, c.message, c.sig, c.principal, at)
			if (ours == nil) != c.ok {
				t.Errorf("Verify: %v, want ok=%v", ours, c.ok)
			}
			if (theirs == nil) != c.ok {
				t.Errorf("ssh-keygen -Y verify: %v, want ok=%v", theirs, c.ok)
			}
		})
	}
}

// ssh-keygen accepts sha256 signatures; receipts are stricter and require sha512 (receipt
// contract).
func TestVerify_R4_RefusesSHA256(t *testing.T) {
	key, pub := testkit.NewSigningKey(t)
	msg := []byte("mintmark/v1\n")
	sig := testkit.Sign(t, key, msg, ns, "sha256")
	ours, theirs := verifyBoth(t, "mint-01 "+pub, msg, sig, "mint-01", time.Now())
	if ours == nil || !strings.Contains(ours.Error(), "sha256") {
		t.Errorf("Verify accepted a sha256 signature: %v", ours)
	}
	if theirs != nil {
		t.Errorf("expected ssh-keygen to accept sha256 (this test documents the difference): %v", theirs)
	}
}

func TestVerify_F84_MessageNamesBoth(t *testing.T) {
	key, pub := testkit.NewSigningKey(t)
	msg := []byte("mintmark/v1\n")
	sig := testkit.Sign(t, key, msg, ns, "")
	ours, _ := verifyBoth(t, "mint-02,mint-03 "+pub, msg, sig, "mint-01", time.Now())
	if ours == nil || !strings.Contains(ours.Error(), "mint-01") || !strings.Contains(ours.Error(), "mint-02,mint-03") {
		t.Errorf("error should name the claimed name and the entry's principals: %v", ours)
	}
}

func TestUnarmor_Strict(t *testing.T) {
	key, _ := testkit.NewSigningKey(t)
	good := string(testkit.Sign(t, key, []byte("x"), ns, ""))
	if _, err := Unarmor([]byte(good)); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(good, "\n"), "\n")
	join := func(l []string) []byte { return []byte(strings.Join(l, "\n") + "\n") }
	rewrap := append([]string{lines[0]}, lines[1][:69], lines[1][69:]+lines[2])
	rewrap = append(rewrap, lines[3:]...)
	for name, bad := range map[string][]byte{
		"no final LF":         []byte(strings.TrimSuffix(good, "\n")),
		"content after armor": []byte(good + "extra\n"),
		"blank line after":    []byte(good + "\n"),
		"CRLF":                []byte(strings.ReplaceAll(good, "\n", "\r\n")),
		"line not 70":         join(rewrap),
		"bad base64":          []byte(strings.Replace(good, lines[1], "!"+lines[1][1:], 1)),
		"wrong header":        []byte(strings.Replace(good, "SSH SIGNATURE", "PGP SIGNATURE", 1)),
		"empty body":          join([]string{lines[0], lines[len(lines)-1]}),
	} {
		if _, err := Unarmor(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseSignature_Malformed(t *testing.T) {
	key, _ := testkit.NewSigningKey(t)
	blob, err := Unarmor(testkit.Sign(t, key, []byte("x"), ns, ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSignature(blob); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{
		"truncated":      blob[:len(blob)-1],
		"trailing bytes": append(append([]byte{}, blob...), 0),
		"wrong magic":    append([]byte("XSHSIG"), blob[6:]...),
		"version 2":      append(append([]byte("SSHSIG"), 0, 0, 0, 2), blob[10:]...),
		"empty":          nil,
	} {
		if _, err := ParseSignature(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
