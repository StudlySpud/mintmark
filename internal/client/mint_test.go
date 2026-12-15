package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// mintFixture is a minted response made with real keys, served by a fake minter that a test can
// tamper with, and an empty checkout whose .sops.yaml matches the files.
type mintFixture struct {
	src      *testkit.Repo // where the files were minted
	checkout *testkit.Repo
	co       Checkout
	req      *MintRequest
	resp     MintResponse
	signers  string // allowed_signers with the right minter key
	key      string // the minter's signing key
}

const fxPath = "hosts/app-host-02/secrets/myapp/"

func newMintFixture(t *testing.T) *mintFixture {
	t.Helper()
	f := &mintFixture{src: testkit.NewRepo(t), checkout: testkit.NewRepo(t)}
	_, rcpt := testkit.NewAgeKey(t, true)
	key, pub := testkit.NewSigningKey(t)
	f.signers = testkit.AllowedSigner("mint-01", pub) + "\n"
	for _, r := range []*testkit.Repo{f.src, f.checkout} {
		r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{rcpt}})
	}
	f.req = &MintRequest{Host: "app-host-02", Service: "myapp"}
	f.resp = MintResponse{RequestID: testkit.NewRequestID(), Fingerprint: "SHA256:x"}
	// The receipts are minted at 04:05:06; the clock reads five minutes later.
	setNow(t, time.Date(2026, 12, 3, 4, 10, 6, 0, time.UTC))
	for _, n := range []string{"MYAPP_A", "MYAPP_B"} {
		p := fxPath + n + ".env.sops"
		testkit.Encrypt(t, f.src, p, n, testkit.Canary(n))
		rc := testkit.Mint(t, f.src, p, key, testkit.Fields{MintedFor: "app-host-02", RequestID: f.resp.RequestID, MintedAt: "2026-12-03T04:05:06Z"})
		f.key = key
		f.req.Secrets = append(f.req.Secrets, SecretRequest{Name: n, Type: "uuid", Rotation: "allowed"})
		f.resp.Files = append(f.resp.Files, MintedFile{Name: n, Rotation: "allowed", Path: p, File: string(f.src.ReadFile(p)),
			ReceiptPath: p + ".mint", Receipt: string(rc)})
	}
	f.checkout.WriteAllowedSigners(testkit.AllowedSigner("mint-01", pub))
	root, err := filepath.EvalSymlinks(f.checkout.Dir)
	if err != nil {
		t.Fatal(err)
	}
	f.co = Checkout{Root: root, SopsYAML: f.checkout.ReadFile(".sops.yaml"), AllowedSigners: []byte(f.signers)}
	return f
}

// setNow fixes the client's clock for one test.
func setNow(t *testing.T, at time.Time) {
	old := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = old })
}

// serve answers POST /v1/mint with body and status, as a minter would.
func serve(t *testing.T, status int, body []byte) *Caller {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		w.Write(body)
	}))
	t.Cleanup(ts.Close)
	s, err := ServerURL(ts.URL, false, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCaller(s, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// run sends the fixture's request to a fake minter answering resp, then checks the answer, as the
// command does before writing.
func (f *mintFixture) run(t *testing.T, resp any) error {
	t.Helper()
	b, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	r, err := serve(t, http.StatusCreated, b).Mint(context.Background(), f.req)
	if err != nil {
		return err
	}
	return CheckMint(f.co, f.req, r)
}

// TestCheckMint_FR003_GoodAnswer: an honest answer passes, with and without allowed_signers.
func TestCheckMint_FR003_GoodAnswer(t *testing.T) {
	f := newMintFixture(t)
	if err := f.run(t, f.resp); err != nil {
		t.Fatal(err)
	}
	f.co.AllowedSigners = nil
	if err := f.run(t, f.resp); err != nil {
		t.Fatal(err)
	}
	f.co.Policy = &policy.Policy{PathTemplate: "hosts/{host}/secrets/{service}/{name}.env.sops"}
	if err := f.run(t, f.resp); err != nil {
		t.Fatal(err)
	}
}

// TestCheckMint_FR004_Tampered: every way an answer can be wrong is a BadResponse naming its
// check (US1 AC4); the command writes nothing on one (TestMint_US1_AC4_BadAnswerWritesNothing).
func TestCheckMint_FR004_Tampered(t *testing.T) {
	outside := t.TempDir()
	for _, c := range []struct {
		what   string
		change func(t *testing.T, f *mintFixture, r *MintResponse)
		check  string
	}{
		{"path with ..", func(_ *testing.T, _ *mintFixture, r *MintResponse) {
			r.Files[0].Path = "hosts/../../etc/MYAPP_A.env.sops"
			r.Files[0].ReceiptPath = r.Files[0].Path + ".mint"
		}, "path"},
		{"absolute path", func(_ *testing.T, _ *mintFixture, r *MintResponse) {
			r.Files[0].Path = "/tmp/MYAPP_A.env.sops"
			r.Files[0].ReceiptPath = r.Files[0].Path + ".mint"
		}, "path"},
		{"symlinked parent outside", func(t *testing.T, f *mintFixture, _ *MintResponse) {
			if err := os.MkdirAll(f.checkout.Path("hosts"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, f.checkout.Path("hosts/app-host-02")); err != nil {
				t.Fatal(err)
			}
		}, "path"},
		{"receipt path", func(_ *testing.T, _ *mintFixture, r *MintResponse) { r.Files[0].ReceiptPath = "x.mint" }, "path"},
		{"duplicate path", func(_ *testing.T, _ *mintFixture, r *MintResponse) {
			r.Files[1].Path, r.Files[1].ReceiptPath = r.Files[0].Path, r.Files[0].ReceiptPath
		}, "path"},
		{"wrong host", func(_ *testing.T, f *mintFixture, _ *MintResponse) { f.req.Host = "app-host-01" }, "receipt"},
		{"wrong service", func(_ *testing.T, f *mintFixture, _ *MintResponse) { f.req.Service = "other" }, "receipt"},
		{"wrong rotation", func(_ *testing.T, f *mintFixture, r *MintResponse) {
			f.req.Secrets[0].Rotation, r.Files[0].Rotation = "forbidden", "forbidden"
		}, "receipt"},
		{"rotation differs from request", func(_ *testing.T, _ *mintFixture, r *MintResponse) { r.Files[0].Rotation = "forbidden" }, "response"},
		{"a secret not asked for", func(_ *testing.T, f *mintFixture, _ *MintResponse) { f.req.Secrets[1].Name = "MYAPP_C" }, "response"},
		{"too few files", func(_ *testing.T, _ *mintFixture, r *MintResponse) { r.Files = r.Files[:1] }, "response"},
		{"swapped files", func(_ *testing.T, _ *mintFixture, r *MintResponse) {
			r.Files[0].File, r.Files[1].File = r.Files[1].File, r.Files[0].File
		}, "content-hash"},
		{"bad signature", func(t *testing.T, f *mintFixture, _ *MintResponse) {
			_, other := testkit.NewSigningKey(t)
			f.co.AllowedSigners = []byte(testkit.AllowedSigner("mint-01", other) + "\n")
		}, "signature"},
		{"wrong recipients", func(t *testing.T, f *mintFixture, _ *MintResponse) {
			_, r2 := testkit.NewAgeKey(t, true)
			f.checkout.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r2}})
			f.co.SopsYAML = f.checkout.ReadFile(".sops.yaml")
		}, "recipients"},
		{"replayed older receipt (another request id)", func(t *testing.T, f *mintFixture, r *MintResponse) {
			p := r.Files[0].Path
			old := testkit.NewRepo(t)
			old.WriteFile(".sops.yaml", f.src.ReadFile(".sops.yaml"))
			testkit.Encrypt(t, old, p, "MYAPP_A", testkit.Canary("MYAPP_A"))
			rc := testkit.Mint(t, old, p, f.key, testkit.Fields{MintedFor: "app-host-02"})
			r.Files[0].File, r.Files[0].Receipt = string(old.ReadFile(p)), string(rc)
		}, "receipt"},
		{"replayed receipt with this request id but old", func(t *testing.T, f *mintFixture, _ *MintResponse) {
			setNow(t, time.Date(2026, 12, 4, 4, 5, 6, 0, time.UTC))
		}, "receipt"},
		{"receipt from the future", func(t *testing.T, f *mintFixture, _ *MintResponse) {
			setNow(t, time.Date(2026, 12, 3, 3, 40, 0, 0, time.UTC))
		}, "receipt"},
		{"path inside .git", func(_ *testing.T, _ *mintFixture, r *MintResponse) {
			r.Files[0].Path = ".GIT/hooks/MYAPP_A.env.sops"
			r.Files[0].ReceiptPath = r.Files[0].Path + ".mint"
		}, "path"},
		{"path inside .mintmark", func(_ *testing.T, _ *mintFixture, r *MintResponse) {
			r.Files[0].Path = "hosts/.mintmark/MYAPP_A.env.sops"
			r.Files[0].ReceiptPath = r.Files[0].Path + ".mint"
		}, "path"},
		{"non-ASCII path", func(_ *testing.T, _ *mintFixture, r *MintResponse) {
			r.Files[0].Path = "hosts/app-host-02/myapp/MYAPP_Å.env.sops"
			r.Files[0].ReceiptPath = r.Files[0].Path + ".mint"
		}, "path"},
		{"not where the checkout's policy puts it", func(t *testing.T, f *mintFixture, _ *MintResponse) {
			f.co.Policy = &policy.Policy{PathTemplate: "hosts/{host}/{service}/{name}.env.sops"}
		}, "path"},
		{"CRLF", func(_ *testing.T, _ *mintFixture, r *MintResponse) {
			r.Files[0].File = strings.Replace(r.Files[0].File, "\n", "\r\n", 1)
		}, "line-endings"},
	} {
		t.Run(c.what, func(t *testing.T) {
			f := newMintFixture(t)
			r := f.resp
			r.Files = append([]MintedFile{}, f.resp.Files...)
			c.change(t, f, &r)
			err := f.run(t, r)
			var bad *BadResponse
			if !errors.As(err, &bad) || bad.Check != c.check {
				t.Fatalf("got %v (%T), want a %s failure", err, err, c.check)
			}
			testkit.CheckNoLeak(t, []byte(err.Error()))
		})
	}
}

// TestMint_FR004_NotAMinter: answers that are not the API's are Unreachable or BadResponse, and a
// refusal carries its code and filtered detail.
func TestMint_FR004_NotAMinter(t *testing.T) {
	f := newMintFixture(t)
	big := make([]byte, maxResponse+10)
	for i := range big {
		big[i] = ' '
	}
	for _, c := range []struct {
		what   string
		status int
		body   []byte
		want   any
	}{
		{"oversized", 201, big, &Unreachable{}},
		{"html", 502, []byte("<html>"), &Unreachable{}},
		{"unknown field", 201, []byte(`{"request_id":"x","files":[],"extra":1}`), &BadResponse{}},
		{"trailing data", 201, []byte(`{"request_id":"x","files":[]} {}`), &BadResponse{}},
		{"refused", 403, []byte(`{"error":"host_not_permitted","detail":"host not permitted\u001b[2J for this token","request_id":"r1"}`), &Refused{}},
	} {
		_, err := serve(t, c.status, c.body).Mint(context.Background(), f.req)
		switch c.want.(type) {
		case *Unreachable:
			var u *Unreachable
			if !errors.As(err, &u) {
				t.Errorf("%s: %v (%T)", c.what, err, err)
			}
		case *BadResponse:
			var b *BadResponse
			if !errors.As(err, &b) {
				t.Errorf("%s: %v (%T)", c.what, err, err)
			}
		case *Refused:
			var r *Refused
			if !errors.As(err, &r) || r.Code != "host_not_permitted" || strings.ContainsRune(r.Detail, 0x1b) || r.RequestID != "r1" || !r.NoToken {
				t.Errorf("%s: %+v", c.what, err)
			}
		}
	}
	// A redirect is never followed.
	ts := httptest.NewServer(http.RedirectHandler("https://elsewhere.example.com/", http.StatusFound))
	defer ts.Close()
	s, _ := ServerURL(ts.URL, false, func(string) string { return "" })
	c, _ := NewCaller(s, "", "")
	if _, err := c.Mint(context.Background(), f.req); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("redirect: %v", err)
	}
}

// TestTemplateFolder_R6: the folder a new index goes in, from a host's path template.
func TestTemplateFolder_R6(t *testing.T) {
	for _, c := range []struct{ tmpl, want string }{
		{"hosts/app-host-01/secrets/{service}/{name}.env.sops", "hosts/app-host-01/secrets"},
		{"{service}/app-host-01/{name}.env.sops", "myapp/app-host-01"},
		{"app-host-01/{service}/{name}.env.sops", "app-host-01"},
		{"{service}/{name}.env.sops", ""},
	} {
		got, err := TemplateFolder(c.tmpl, "app-host-01", "myapp")
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.tmpl, got, err, c.want)
		}
	}
	// The host's segment is matched whole: host db is not the segment dbadmin.
	for _, c := range []struct{ tmpl, want string }{
		{"{service}/dbadmin/db/{name}.env.sops", "myapp/dbadmin/db"},
	} {
		got, err := TemplateFolder(c.tmpl, "db", "myapp")
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.tmpl, got, err, c.want)
		}
	}
	if _, err := TemplateFolder("hosts/app-host-01/{name}.env.sops", "app-host-01", "myapp"); err == nil {
		t.Error("a template without {service} gave a folder")
	}
}
