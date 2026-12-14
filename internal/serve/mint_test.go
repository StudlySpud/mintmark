package serve_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// minted is a 201 body (section 5.3).
type minted struct {
	RequestID   string `json:"request_id"`
	Fingerprint string `json:"signing_key_fingerprint"`
	Files       []struct {
		Name        string `json:"name"`
		Rotation    string `json:"rotation"`
		Path        string `json:"path"`
		File        string `json:"file"`
		ReceiptPath string `json:"receipt_path"`
		Receipt     string `json:"receipt"`
	} `json:"files"`
}

// mintOK posts request with tok and requires 201, returning the body.
func mintOK(t *testing.T, m *testkit.Minter, tok, request string) minted {
	t.Helper()
	r := m.Mint(tok, []byte(request))
	if r.Status != 201 {
		t.Fatalf("mint: %d %s\n%s", r.Status, r.Body, m.Output())
	}
	var out minted
	if err := json.Unmarshal(r.Body, &out); err != nil {
		t.Fatalf("201 body is not JSON: %v", err)
	}
	return out
}

const twoSecrets = `{"host":"app-host-01","service":"myapp","secrets":[
 {"name":"MYAPP_JWT_SECRET","type":"base64","bytes":32,"rotation":"allowed","comment":"Signs login sessions."},
 {"name":"MYAPP_DB_PASSWORD","type":"alphanumeric","length":40,"rotation":"forbidden"}]}`

// TestMint_F4_OneFilePerSecret: US1 scenario 1. One file and one receipt per secret, in request
// order, at the policy's path, each file holding only its own variable.
func TestMint_F4_OneFilePerSecret(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	out := mintOK(t, m, tok, twoSecrets)
	if len(out.Files) != 2 || out.Files[0].Name != "MYAPP_JWT_SECRET" || out.Files[1].Name != "MYAPP_DB_PASSWORD" {
		t.Fatalf("files: %+v", out.Files)
	}
	for i, fl := range out.Files {
		want := "hosts/app-host-01/secrets/myapp/" + fl.Name + ".env.sops"
		if fl.Path != want || fl.ReceiptPath != want+".mint" {
			t.Errorf("file %d: path %s, receipt %s; want %s", i, fl.Path, fl.ReceiptPath, want)
		}
		p, err := sopsfile.Parse(fl.Path, []byte(fl.File))
		if err != nil {
			t.Fatalf("file %d does not parse strictly: %v", i, err)
		}
		if len(p.Variables) != 1 || p.Variables[0] != fl.Name {
			t.Errorf("file %d holds %v, want only %s (F4)", i, p.Variables, fl.Name)
		}
		if !strings.HasSuffix(fl.File, "\n") || strings.Contains(fl.File, "\r") || !strings.HasSuffix(fl.Receipt, "\n") {
			t.Errorf("file %d: not LF-terminated LF-only text", i)
		}
	}
	if out.Files[0].Rotation != "allowed" || out.Files[1].Rotation != "forbidden" {
		t.Errorf("rotations: %s, %s", out.Files[0].Rotation, out.Files[1].Rotation)
	}
}

// TestMint_F3_DecryptsToRequestedTypeAndSize: US1 scenario 3. Each file decrypts, with the
// host's key and with the operator's, to a value of the type and size asked for.
func TestMint_F3_DecryptsToRequestedTypeAndSize(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	out := mintOK(t, m, tok, `{"host":"app-host-01","service":"myapp","secrets":[
 {"name":"MYAPP_B64","type":"base64","bytes":32,"rotation":"allowed"},
 {"name":"MYAPP_B64URL","type":"base64url","bytes":48,"rotation":"allowed"},
 {"name":"MYAPP_HEX","type":"hex","bytes":16,"rotation":"allowed"},
 {"name":"MYAPP_ALNUM","type":"alphanumeric","length":128,"rotation":"allowed"},
 {"name":"MYAPP_ID","type":"uuid","rotation":"allowed"}]}`)
	check := map[string]func(string) bool{
		"MYAPP_B64": func(v string) bool { b, err := base64.StdEncoding.DecodeString(v); return err == nil && len(b) == 32 },
		"MYAPP_B64URL": func(v string) bool {
			b, err := base64.RawURLEncoding.DecodeString(v)
			return err == nil && len(b) == 48
		},
		"MYAPP_HEX": func(v string) bool {
			b, err := hex.DecodeString(v)
			return err == nil && len(b) == 16 && strings.ToLower(v) == v
		},
		"MYAPP_ALNUM": regexp.MustCompile(`^[A-Za-z0-9]{128}$`).MatchString,
		"MYAPP_ID":    regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString,
	}
	for _, fl := range out.Files {
		for _, key := range []string{f.hostKey, f.opAgeKey} {
			vals := testkit.DecryptValues(t, []byte(fl.File), key)
			v, ok := vals[fl.Name]
			if len(vals) != 1 || !ok {
				t.Fatalf("%s decrypts to %d variables", fl.Name, len(vals))
			}
			if !check[fl.Name](v) {
				t.Errorf("%s: the value (%d characters, withheld) is not of the requested type and size (F3)", fl.Name, len(v))
			}
		}
	}
}

// TestMint_F10_FreshValues: US1 scenario 6. Minting the same request again gives new values and
// new ciphertext.
func TestMint_F10_FreshValues(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	req := `{"host":"app-host-01","service":"myapp","secrets":[{"name":"MYAPP_KEY","type":"hex","bytes":16,"rotation":"allowed"}]}`
	a, b := mintOK(t, m, tok, req), mintOK(t, m, tok, req)
	va := testkit.DecryptValues(t, []byte(a.Files[0].File), f.hostKey)["MYAPP_KEY"]
	vb := testkit.DecryptValues(t, []byte(b.Files[0].File), f.hostKey)["MYAPP_KEY"]
	if va == vb || a.Files[0].File == b.Files[0].File || a.RequestID == b.RequestID {
		t.Fatal("a second mint repeated a value, a file or a request id (F10)")
	}
}

// TestMint_F11_ReceiptFormatAndSignature: US1 scenario 4. The receipt has exactly the contract's
// fields, names the token by name and id and the minter by its configured name, and verifies
// with ssh-keygen against the key the minter publishes.
func TestMint_F11_ReceiptFormatAndSignature(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	id, _ := tokens.ParseToken(tok)
	out := mintOK(t, m, tok, twoSecrets)
	var key struct {
		AllowedSigners string `json:"allowed_signers"`
		Fingerprint    string `json:"fingerprint"`
	}
	if err := json.Unmarshal(m.Do("GET", "/v1/signing-key", "", "", nil).Body, &key); err != nil {
		t.Fatal(err)
	}
	if out.Fingerprint != key.Fingerprint {
		t.Errorf("signing_key_fingerprint %s, want the minter's %s", out.Fingerprint, key.Fingerprint)
	}
	dir := t.TempDir()
	signers := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(signers, []byte(key.AllowedSigners+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i, fl := range out.Files {
		rc, err := receipt.Parse([]byte(fl.Receipt))
		if err != nil {
			t.Fatalf("receipt %d: %v", i, err)
		}
		p, _ := sopsfile.Parse(fl.Path, []byte(fl.File))
		want := receipt.Fields{ContentSHA256: p.ContentHash, Name: fl.Name, Service: "myapp", MintedFor: "app-host-01",
			Rotation: fl.Rotation, Requester: "agent-cloud", RequesterID: id, MintedBy: "mint-01", RequestID: out.RequestID,
			MintedAt: rc.MintedAt}
		if i == 0 {
			want.Comment = "Signs login sessions."
		}
		if rc.Fields != want {
			t.Errorf("receipt %d fields:\n got %+v\nwant %+v", i, rc.Fields, want)
		}
		msg := filepath.Join(dir, "manifest")
		sig := msg + ".sig"
		os.WriteFile(msg, rc.Manifest, 0o600)
		os.WriteFile(sig, []byte(fl.Receipt[len(rc.Manifest)+1:]), 0o600)
		cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", signers, "-I", "mint-01", "-n", "mintmark/v1", "-s", sig)
		in, _ := os.Open(msg)
		cmd.Stdin = in
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("receipt %d: ssh-keygen -Y verify: %v\n%s", i, err, b)
		}
		in.Close()
	}
}
