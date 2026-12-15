package client

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeCA writes the test server's certificate as a PEM bundle.
func writeCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func get(t *testing.T, c *http.Client, url string) error {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

// TestTransport_R2_CAFile: a private CA given with --ca-file (or MINTMARK_CA_FILE) is trusted
// beside the system's; without it the same server is refused.
func TestTransport_R2_CAFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := get(t, c, srv.URL); err == nil {
		t.Error("a server signed by an unknown CA was trusted without --ca-file")
	}
	ca := writeCA(t, srv)
	c, err = New(Options{CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	if err := get(t, c, srv.URL); err != nil {
		t.Errorf("with --ca-file: %v", err)
	}
}

// TestCAFileFrom_R2: the flag wins over the variable; neither is "".
func TestCAFileFrom_R2(t *testing.T) {
	if got := CAFileFrom("a.pem", env(map[string]string{CAFileEnv: "b.pem"})); got != "a.pem" {
		t.Errorf("flag and variable: %q", got)
	}
	if got := CAFileFrom("", env(map[string]string{CAFileEnv: "b.pem"})); got != "b.pem" {
		t.Errorf("variable only: %q", got)
	}
	if got := CAFileFrom("", env(nil)); got != "" {
		t.Errorf("neither: %q", got)
	}
}

// TestTransport_R2_BadCAFile: a missing file, or one holding no certificate, is refused, naming
// the file and never printing its content.
func TestTransport_R2_BadCAFile(t *testing.T) {
	dir := t.TempDir()
	junk := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(junk, []byte("CANARY-not-a-certificate\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, "missing.pem"), junk} {
		_, err := New(Options{CAFile: p})
		if err == nil {
			t.Errorf("%s: accepted", p)
			continue
		}
		if !strings.Contains(err.Error(), p) || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("%s: error %q", p, err)
		}
	}
}

// TestTransport_R2_RedirectRefused: a redirect could take a call to another server: refused.
func TestTransport_R2_RedirectRefused(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer srv.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := get(t, c, srv.URL); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("redirect followed or not named: %v", err)
	}
}

// TestTransport_R2_Proxy: the mint client's transport takes the proxy from the environment;
// the status commands' does not.
func TestTransport_R2_Proxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	req, _ := http.NewRequest(http.MethodGet, "https://mint.example.com/v1/types", nil)
	for _, c := range []struct {
		proxy bool
		want  string
	}{{true, "proxy.invalid:3128"}, {false, ""}} {
		cl, err := New(Options{Proxy: c.proxy})
		if err != nil {
			t.Fatal(err)
		}
		tr := cl.Transport.(*http.Transport)
		got := ""
		if tr.Proxy != nil {
			u, err := tr.Proxy(req)
			if err != nil {
				t.Fatal(err)
			}
			if u != nil {
				got = u.Host
			}
		}
		if got != c.want {
			t.Errorf("Proxy %v: proxy %q, want %q", c.proxy, got, c.want)
		}
	}
}
