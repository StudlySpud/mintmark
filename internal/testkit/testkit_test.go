package testkit

import (
	"os/exec"
	"strings"
	"testing"
)

// TestKit_EndToEnd checks the kit against the real tools: a file encrypted, re-keyed and minted
// here gives the F16 hash the shell gives, and the receipt passes ssh-keygen -Y verify.
func TestKit_EndToEnd(t *testing.T) {
	r := NewRepo(t)
	k1, r1 := NewAgeKey(t, true)
	_, r2 := NewAgeKey(t, false)
	path := "hosts/app-host-01/secrets/myapp/MYAPP_JWT_SECRET.env.sops"
	r.WriteSopsYAML(Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r1}})
	Encrypt(t, r, path, "MYAPP_JWT_SECRET", Canary("jwt"))

	before := ContentHash(r.ReadFile(path))
	if got := shellHash(t, r.Path(path)); got != before {
		t.Fatalf("ContentHash %s, shell %s", before, got)
	}
	r.WriteSopsYAML(Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r1, r2}})
	Rekey(t, r, path, k1)
	if after := ContentHash(r.ReadFile(path)); after != before {
		t.Fatalf("re-key changed the content hash")
	}
	if !strings.Contains(string(r.ReadFile(path)), r2) {
		t.Fatal("re-key did not add the second recipient")
	}

	key, pub := NewSigningKey(t)
	r.WriteAllowedSigners(AllowedSigner("mint-01", pub))
	rc := Mint(t, r, path, key, Fields{})
	manifest, sig, _ := strings.Cut(string(rc), "\n\n")
	r.WriteFile("sig", []byte(sig))
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", r.Path(".mintmark/allowed_signers"),
		"-I", "mint-01", "-n", "mintmark/v1", "-s", r.Path("sig"))
	cmd.Stdin = strings.NewReader(manifest + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify: %v\n%s", err, out)
	}
	r.Commit("one secret")
}

func shellHash(t *testing.T, file string) string {
	t.Helper()
	out, err := exec.Command("sh", "-c",
		`grep -vE '^sops_age__list_[0-9]+__map_(recipient|enc)=' "$1" | sha256sum`, "sh", file).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(out))[0]
}
