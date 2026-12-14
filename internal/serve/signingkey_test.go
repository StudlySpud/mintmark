package serve_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// signingKey is GET /v1/signing-key's body.
type signingKey struct {
	Name           string `json:"name"`
	PublicKey      string `json:"public_key"`
	Fingerprint    string `json:"fingerprint"`
	AllowedSigners string `json:"allowed_signers"`
}

func getSigningKey(t *testing.T, m *testkit.Minter) signingKey {
	t.Helper()
	r := m.Do("GET", "/v1/signing-key", "", "", nil)
	if r.Status != 200 || r.Header.Get("Content-Type") != "application/json; charset=utf-8" || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("signing-key: %d %v", r.Status, r.Header)
	}
	var k signingKey
	dec := json.NewDecoder(strings.NewReader(string(r.Body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&k); err != nil {
		t.Fatal(err)
	}
	return k
}

// pubOnly is a public key line without its comment.
func pubOnly(line string) string {
	f := strings.Fields(line)
	return f[0] + " " + f[1]
}

// TestServe_F31_GeneratedKeyReused: US4 scenario 3. A first start generates the key in the data
// directory (0600, .pub 0644) and logs it once; a restart reuses it.
func TestServe_F31_GeneratedKeyReused(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	k1 := getSigningKey(t, m)
	gen := logLines(t, m, "signing_key_generated")
	if len(gen) != 1 || gen[0]["public_key"] != k1.PublicKey || gen[0]["fingerprint"] != k1.Fingerprint {
		t.Fatalf("signing_key_generated %v, key %v", gen, k1)
	}
	m.Stop()
	for p, mode := range map[string]os.FileMode{"signing_key": 0o600, "signing_key.pub": 0o644} {
		if fi, err := os.Stat(filepath.Join(f.data, p)); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v, want mode %04o", p, fi, err, mode)
		}
	}
	if k1.Name != "mint-01" || k1.AllowedSigners != `mint-01 namespaces="mintmark/v1" `+k1.PublicKey ||
		pubOnly(string(mustRead(t, filepath.Join(f.data, "signing_key.pub")))) != k1.PublicKey {
		t.Errorf("signing key %+v", k1)
	}
	m = f.start()
	if k2 := getSigningKey(t, m); k2 != k1 {
		t.Errorf("restart: %v, want the same key %v", k2, k1)
	}
	if len(logLines(t, m, "signing_key_generated")) != 0 {
		t.Error("a key was generated again")
	}
}

// TestServe_F31_SuppliedKey: US4 scenario 4. With signing_key_file the minter uses that key and
// generates none.
func TestServe_F31_SuppliedKey(t *testing.T) {
	f := newFixture(t)
	key, pub := testkit.NewSigningKey(t)
	f.config += "signing_key_file: " + key + "\n"
	m := f.start()
	if k := getSigningKey(t, m); k.PublicKey != pubOnly(pub) {
		t.Errorf("served %s, want the supplied %s", k.PublicKey, pub)
	}
	if _, err := os.Stat(filepath.Join(f.data, "signing_key")); err == nil {
		t.Error("a key was generated in the data directory")
	}
}

// TestServe_F33_SigningKeyEndpointMatchesShow: US4 scenario 5, F33. signing-key show prints the
// same four values the endpoint serves.
func TestServe_F33_SigningKeyEndpointMatchesShow(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	k := getSigningKey(t, m)
	cfg := filepath.Join(t.TempDir(), "mintmark.yaml")
	if err := os.WriteFile(cfg, []byte(strings.ReplaceAll(f.config, "{{listen}}", "127.0.0.1:1")), 0o600); err != nil {
		t.Fatal(err)
	}
	res := testkit.Run(t, t.TempDir(), "signing-key", "show", "--config", cfg, "--data-dir", f.data)
	want := "name: " + k.Name + "\npublic_key: " + k.PublicKey + "\nfingerprint: " + k.Fingerprint + "\nallowed_signers: " + k.AllowedSigners + "\n"
	if res.Code != 0 || string(res.Stdout) != want {
		t.Errorf("signing-key show: exit %d\n%s\nwant\n%s", res.Code, res.Stdout, want)
	}
}

// TestSigningKeyShow_NoKeyGeneratesNothing: before the first start there is no key; show says
// so, exits 1 and writes nothing.
func TestSigningKeyShow_NoKeyGeneratesNothing(t *testing.T) {
	data := t.TempDir()
	cfg := filepath.Join(t.TempDir(), "mintmark.yaml")
	if err := os.WriteFile(cfg, []byte(strings.ReplaceAll(baseConfig, "{{listen}}", "127.0.0.1:1")), 0o600); err != nil {
		t.Fatal(err)
	}
	res := testkit.Run(t, t.TempDir(), "signing-key", "show", "--config", cfg, "--data-dir", data)
	if res.Code != 1 || !strings.Contains(string(res.Stderr), "no signing key yet: start mintmark serve once") {
		t.Errorf("exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	if es, _ := os.ReadDir(data); len(es) != 0 {
		t.Errorf("show wrote %v", es)
	}
}

// TestServe_F32_NoPrivateKeyOpened: FR-025, invariant 2. The minter never opens its signing key;
// only ssh-keygen does. The configured key path holds a decoy that ssh-keygen never sees: a
// wrapper on PATH gives the real ssh-keygen the real key instead. Any open of the decoy, which
// inotify reports, is therefore Mintmark's own.
func TestServe_F32_NoPrivateKeyOpened(t *testing.T) {
	f := newFixture(t)
	real, pub := testkit.NewSigningKey(t)
	dir := t.TempDir()
	decoy := filepath.Join(dir, "signing_key")
	if err := os.WriteFile(decoy, []byte("decoy, never a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(decoy+".pub", []byte(pub+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	wrapper := `#!/bin/sh
# Swap the decoy for the real key, then run the real ssh-keygen.
n=0
for a in "$@"; do
  n=$((n+1))
  if [ "$a" = "` + decoy + `" ]; then set -- "$@" "` + real + `"; else set -- "$@" "$a"; fi
done
shift "$n"
exec "` + keygen + `" "$@"
`
	if err := os.WriteFile(filepath.Join(bin, "ssh-keygen"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	f.config += "signing_key_file: " + decoy + "\n"
	opens := testkit.WatchOpens(t, decoy)
	o := f.opts()
	o.Env = []string{"PATH=" + bin + ":" + os.Getenv("PATH")}
	m := testkit.StartServe(t, o)
	if k := getSigningKey(t, m); k.PublicKey != pubOnly(pub) {
		t.Fatalf("served %s, want %s", k.PublicKey, pub)
	}
	m.Stop()
	if n := opens(); n != 0 {
		t.Errorf("the signing key was opened %d times by Mintmark", n)
	}
}
