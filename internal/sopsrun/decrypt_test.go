package sopsrun

import (
	"context"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// decryptRepo makes a repository whose .sops.yaml encrypts to a fresh host key and one dotenv
// file with two values, and points sops's key search at an empty home so only
// SOPS_AGE_KEY_FILE can supply a key.
func decryptRepo(t *testing.T) (r *testkit.Repo, keyFile, rel string, values []string) {
	t.Helper()
	r = testkit.NewRepo(t)
	keyFile, rcpt := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{rcpt}})
	rel = "hosts/app-host-01/myapp/.env.sops"
	values = []string{testkit.Canary("dec-a"), testkit.Canary("dec-b")}
	testkit.EncryptLines(t, r, rel, "MYAPP_API_TOKEN="+values[0], "MYAPP_DB_PASSWORD="+values[1])
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("SOPS_AGE_KEY", "")
	return r, keyFile, rel, values
}

func never(string) bool { return false }

// TestDecrypt_T024: with the host key, Decrypt returns the dotenv plaintext; with no key or a
// key the file is not encrypted to, it fails naming the file and sops's exit status, and the
// error carries no value.
func TestDecrypt_T024(t *testing.T) {
	r, keyFile, rel, values := decryptRepo(t)
	data := r.ReadFile(rel)

	t.Run("host key", func(t *testing.T) {
		t.Setenv("SOPS_AGE_KEY_FILE", keyFile)
		out, err := Decrypt(context.Background(), r.Dir, rel, data, never)
		if err != nil {
			t.Fatalf("decrypt: %v", err)
		}
		want := "MYAPP_API_TOKEN=" + values[0] + "\nMYAPP_DB_PASSWORD=" + values[1] + "\n"
		if string(out) != want {
			t.Fatal("plaintext differs from what was encrypted (not shown)")
		}
	})

	t.Run("decrypts the bytes given, not the file", func(t *testing.T) {
		t.Setenv("SOPS_AGE_KEY_FILE", keyFile)
		r.WriteFile(rel, []byte("NOT_SOPS=1\n"))
		defer r.WriteFile(rel, data)
		out, err := Decrypt(context.Background(), r.Dir, rel, data, never)
		if err != nil || !strings.Contains(string(out), values[0]) {
			t.Fatalf("decrypt read the file on disk, not the bytes given: %v", err)
		}
		clear(out)
		// A path that looks like a flag reaches sops only inside --filename-override.
		if _, err := Decrypt(context.Background(), r.Dir, "--help", data, never); err != nil {
			t.Fatalf("a path starting with - : %v", err)
		}
	})

	other, _ := testkit.NewAgeKey(t, true)
	for name, key := range map[string]string{"no key": "", "wrong key": other} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("SOPS_AGE_KEY_FILE", key)
			out, err := Decrypt(context.Background(), r.Dir, rel, data, never)
			if err == nil || out != nil {
				t.Fatalf("decrypt without the host key succeeded")
			}
			msg := err.Error()
			if !strings.Contains(msg, rel) || !strings.Contains(msg, "failed with exit status") {
				t.Fatalf("error %q does not name the file and exit status", msg)
			}
			testkit.CheckNoLeak(t, []byte(msg))
		})
	}

	t.Run("message hidden when leaks says so", func(t *testing.T) {
		t.Setenv("SOPS_AGE_KEY_FILE", other)
		_, err := Decrypt(context.Background(), r.Dir, rel, data, func(string) bool { return true })
		if err == nil || !strings.Contains(err.Error(), "its message is not shown") {
			t.Fatalf("error %v: message not replaced when leaks reports a value", err)
		}
	})
}

// TestFilterMessage_R12: sops's standard error is kept printable (control characters, escape
// sequences and C1 codes dropped, line breaks as spaces) and cut at 2 KiB.
func TestFilterMessage_R12(t *testing.T) {
	got := filterMessage([]byte("Error:\x1b[31m red\x1b[0m\nline two\r\x00\u0085end"))
	if got != "Error:[31m red[0m line twoend" {
		t.Fatalf("filtered %q", got)
	}
	long := filterMessage([]byte(strings.Repeat("x", 10_000)))
	if len(long) > maxMessage+3 || !strings.HasSuffix(long, "...") {
		t.Fatalf("long message not cut: %d bytes", len(long))
	}
}

// TestContainsLine_R12: a message quoting a value from the partial plaintext is caught; short
// values (under 4 bytes) are not matched, so ordinary words don't hide every message.
func TestContainsLine_R12(t *testing.T) {
	plain := []byte("A_TOKEN=s3cr3tvalue\nB=ab\n")
	if !containsLine("failed near s3cr3tvalue", plain) {
		t.Fatal("value in message not caught")
	}
	if containsLine("failed: ab", plain) {
		t.Fatal("short value matched")
	}
}
