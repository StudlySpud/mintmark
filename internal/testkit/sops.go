package testkit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Encrypt writes NAME=value to path in the repository, encrypted by the pinned sops under the
// repository's .sops.yaml, as a dotenv file. The value must come from Canary, so that the
// no-leak checks can find it.
func Encrypt(t testing.TB, r *Repo, path, name, value string) {
	t.Helper()
	EncryptLines(t, r, path, name+"="+value)
}

// EncryptLines is Encrypt for a file with several KEY=value lines. Every value must come from
// Canary.
func EncryptLines(t testing.TB, r *Repo, path string, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if _, v, _ := strings.Cut(line, "="); !IsCanary(v) {
			t.Fatalf("testkit.Encrypt: value for %q is not from testkit.Canary", line)
		}
	}
	plain := filepath.Join(t.TempDir(), "plain.env")
	if err := os.WriteFile(plain, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := run(t, r.Dir, nil, nil, "sops", "--disable-version-check", "--config", r.Path(".sops.yaml"), "encrypt",
		"--input-type", "dotenv", "--output-type", "dotenv",
		"--filename-override", path, plain)
	r.WriteFile(path, out)
}

// EncryptAs encrypts plaintext in another sops format ("yaml", "json", "ini" or "binary") to
// path, for tests that need SOPS files that are not dotenv.
func EncryptAs(t testing.TB, r *Repo, path, format string, plaintext []byte) {
	t.Helper()
	plain := filepath.Join(t.TempDir(), "plain")
	if err := os.WriteFile(plain, plaintext, 0o600); err != nil {
		t.Fatal(err)
	}
	out := run(t, r.Dir, nil, nil, "sops", "--disable-version-check", "--config", r.Path(".sops.yaml"), "encrypt",
		"--input-type", format, "--output-type", format,
		"--filename-override", path, plain)
	r.WriteFile(path, out)
}

// Rekey re-encrypts the file's data key to the recipients its .sops.yaml rule now names, as an
// operator does with sops updatekeys. keyFile is an age identity that can decrypt the file; it
// is given to the sops process only (research R2). A dotenv file by Mintmark's naming (.env.sops)
// is named to sops as dotenv, which it would not guess; other formats go by their extension.
func Rekey(t testing.TB, r *Repo, path, keyFile string) {
	t.Helper()
	args := []string{"--disable-version-check", "--config", r.Path(".sops.yaml"), "updatekeys", "-y"}
	if IsDotenvName(path) {
		args = append(args, "--input-type", "dotenv")
	}
	run(t, r.Dir, []string{"SOPS_AGE_KEY_FILE=" + keyFile}, nil, "sops", append(args, path)...)
}
