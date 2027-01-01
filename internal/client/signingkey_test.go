package client

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/StudlySpud/mintmark/internal/sshsig"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// signingKeyAnswer is a genuine GET /v1/signing-key answer for a fresh key named mint-01.
func signingKeyAnswer(t *testing.T) map[string]string {
	t.Helper()
	_, pub := testkit.NewSigningKey(t)
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	return map[string]string{"name": "mint-01", "public_key": line, "fingerprint": sshsig.Fingerprint(k),
		"allowed_signers": `mint-01 namespaces="mintmark/v1" ` + line}
}

// TestParseSigningKey_R13: a genuine answer parses; every field wrong, missing or extra is a
// BadResponse.
func TestParseSigningKey_R13(t *testing.T) {
	good := signingKeyAnswer(t)
	enc := func(m map[string]string) []byte { b, _ := json.Marshal(m); return b }
	mk, err := ParseSigningKey(enc(good))
	if err != nil || mk.Name != "mint-01" || mk.Fingerprint != good["fingerprint"] || mk.Line != good["allowed_signers"] {
		t.Fatalf("good answer: %+v %v", mk, err)
	}
	_, otherPub := testkit.NewSigningKey(t)
	otherKey, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(otherPub))
	// A minter with a post-quantum key (issue #64) answers the same way.
	hybrid := strings.Join(strings.Fields(testkit.NewHybridKey(t, "mint-01").PublicKey)[:2], " ")
	hk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hybrid))
	if err != nil {
		t.Fatal(err)
	}
	mk, err = ParseSigningKey(enc(map[string]string{"name": "mint-01", "public_key": hybrid, "fingerprint": sshsig.Fingerprint(hk),
		"allowed_signers": `mint-01 namespaces="mintmark/v1" ` + hybrid}))
	if err != nil || mk.Key.Type() != testkit.HybridKeyType {
		t.Errorf("a post-quantum key: %+v %v", mk, err)
	}
	for name, change := range map[string]func(m map[string]string){
		"no name":          func(m map[string]string) { delete(m, "name") },
		"bad name":         func(m map[string]string) { m["name"] = "Mint_01" },
		"name with escape": func(m map[string]string) { m["name"] = "mint\x1b[2J" },
		"key with comment": func(m map[string]string) { m["public_key"] += " me@host" },
		"key type rsa":     func(m map[string]string) { m["public_key"] = "ssh-rsa " + strings.Fields(m["public_key"])[1] },
		"key type not the key's": func(m map[string]string) {
			m["public_key"] = testkit.HybridKeyType + " " + strings.Fields(m["public_key"])[1]
		},
		"key not base64":    func(m map[string]string) { m["public_key"] = "ssh-ed25519 !!!" },
		"other fingerprint": func(m map[string]string) { m["fingerprint"] = sshsig.Fingerprint(otherKey) },
		"line other key": func(m map[string]string) {
			m["allowed_signers"] = `mint-01 namespaces="mintmark/v1" ` + strings.TrimSpace(otherPub)
		},
		"line other name": func(m map[string]string) {
			m["allowed_signers"] = strings.Replace(m["allowed_signers"], "mint-01", "mint-02", 1)
		},
		"line wider namespace": func(m map[string]string) {
			m["allowed_signers"] = strings.Replace(m["allowed_signers"], `"mintmark/v1"`, `"mintmark/v1,file"`, 1)
		},
		"line with options": func(m map[string]string) {
			m["allowed_signers"] = strings.Replace(m["allowed_signers"], "namespaces", `valid-before="20300101" namespaces`, 1)
		},
		"extra field": func(m map[string]string) { m["extra"] = "1" },
	} {
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}
		change(m)
		_, err := ParseSigningKey(enc(m))
		var bad *BadResponse
		if !errors.As(err, &bad) {
			t.Errorf("%s: got %v, want a BadResponse", name, err)
		} else if strings.ContainsRune(err.Error(), 0x1b) {
			t.Errorf("%s: the error holds an escape character", name)
		}
	}
}

// FuzzParseSigningKey: no input panics, and whatever parses is self-consistent.
func FuzzParseSigningKey(f *testing.F) {
	f.Add([]byte(`{"name":"mint-01","public_key":"ssh-ed25519 AAAA","fingerprint":"SHA256:x","allowed_signers":"x"}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		mk, err := ParseSigningKey(b)
		if err == nil && (mk.Fingerprint != sshsig.Fingerprint(mk.Key) || !strings.HasPrefix(mk.Line, mk.Name+` namespaces="mintmark/v1" `)) {
			t.Fatalf("inconsistent: %+v", mk)
		}
	})
}
