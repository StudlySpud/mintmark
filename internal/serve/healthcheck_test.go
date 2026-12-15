package serve_test

import (
	"crypto/tls"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestHealthcheck_US4_AC3: mintmark healthcheck against the built binary's minter: exit 0 when
// ready, also with a warning; 1 when not ready, and when nothing answers; 2 on usage (N15). The
// minter's fixture lives in this package, so the test does too.
func TestHealthcheck_US4_AC3(t *testing.T) {
	f := newFixture(t)
	// A sparse audit.jsonl past the warning size: /readyz warns, the healthcheck still passes.
	if err := os.WriteFile(filepath.Join(f.data, "audit.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(f.data, "audit.jsonl"), 100_000_000); err != nil {
		t.Fatal(err)
	}
	m := f.start()
	hc := func(args ...string) testkit.Result {
		return testkit.Run(t, f.data, append([]string{"healthcheck"}, args...)...)
	}
	if r := m.Do("GET", "/readyz", "", "", nil); r.Status != 200 || !strings.Contains(string(r.Body), `"warnings":["audit_file_large"]`) {
		t.Fatalf("/readyz: %d %s", r.Status, r.Body)
	}
	if r := hc("--config", m.ConfigPath()); r.Code != 0 || strings.TrimSpace(string(r.Stdout)) != "ready" {
		t.Fatalf("ready with a warning: %d %s %s", r.Code, r.Stdout, r.Stderr)
	}
	for _, args := range [][]string{{"extra"}, {"--timeout", "0s"}, {"--timeout", "soon"}, {"--nope"}} {
		if r := hc(args...); r.Code != 2 {
			t.Errorf("%v: exit %d, want 2", args, r.Code)
		}
	}
	if r := hc("--config", filepath.Join(t.TempDir(), "absent.yaml")); r.Code != 1 || !strings.HasPrefix(string(r.Stderr), "unreachable: ") {
		t.Fatalf("no configuration: %d %s", r.Code, r.Stderr)
	}
	m.Stop()
	if r := hc("--config", m.ConfigPath(), "--timeout", "2s"); r.Code != 1 || !strings.HasPrefix(string(r.Stderr), "unreachable: ") {
		t.Fatalf("nothing answering: %d %s", r.Code, r.Stderr)
	}

	g := newFixture(t)
	os.Remove(filepath.Join(g.data, "operator_signers"))
	n := g.start()
	if r := testkit.Run(t, g.data, "healthcheck", "--config", n.ConfigPath()); r.Code != 1 || !strings.HasPrefix(string(r.Stderr), "not ready: operator_keys, policy, recipients (") {
		t.Fatalf("not ready: %d %s", r.Code, r.Stderr)
	}
}

// TestHealthcheck_US1_TLSPinnedLeaf: with native TLS, the healthcheck trusts exactly the
// configured certificate (research R8): one for another name, with no address of this machine
// in it, passes on loopback; a configuration naming a different certificate fails, saying so.
// The healthcheck reads no key: its configuration's key_file need not exist.
func TestHealthcheck_US1_TLSPinnedLeaf(t *testing.T) {
	s := newTLSSetup(t, testkit.TLSOptions{DNSNames: []string{"mint.example.com"}, NoIPs: true})
	m := testkit.RunServe(t, s.f.opts())
	hc := func(cfg string) testkit.Result {
		return testkit.Run(t, s.f.data, "healthcheck", "--config", cfg)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		r := hc(m.ConfigPath())
		if r.Code == 0 && strings.TrimSpace(string(r.Stdout)) == "ready" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("healthcheck never passed: %d %s\n%s", r.Code, r.Stderr, m.Output())
		}
		time.Sleep(200 * time.Millisecond)
	}
	cfg, err := os.ReadFile(m.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	other := s.ca.Issue(t, t.TempDir(), testkit.TLSOptions{DNSNames: []string{"mint.example.com"}, NoIPs: true})
	changed := strings.Replace(string(cfg), s.pair.CertFile, other.CertFile, 1)
	changed = strings.Replace(changed, s.pair.KeyFile, filepath.Join(t.TempDir(), "absent.key"), 1)
	p := filepath.Join(t.TempDir(), "mintmark.yaml")
	if err := os.WriteFile(p, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	// Unhealthy, saying why: a refused renewal shows where the operator looks (final review J1).
	if r := hc(p); r.Code != 1 || !strings.HasPrefix(string(r.Stderr), "unreachable: the minter serves a certificate other than the configured cert_file") ||
		!strings.Contains(string(r.Stderr), "refused the new certificate files") || !strings.Contains(string(r.Stderr), "tls_reload_refused") {
		t.Fatalf("another certificate: %d %s", r.Code, r.Stderr)
	}
}

// TestHealthcheck_M1_ExpiredCertificateFails: once the serving certificate has expired, the
// healthcheck fails, saying so, though /readyz still answers 200 with its warning (phase 7
// review M1, operator, 2026-12-15).
func TestHealthcheck_M1_ExpiredCertificateFails(t *testing.T) {
	notAfter := time.Now().Add(6 * time.Second)
	s := newTLSSetup(t, testkit.TLSOptions{NotAfter: notAfter})
	m := s.start()
	if r := testkit.Run(t, s.f.data, "healthcheck", "--config", m.ConfigPath()); r.Code != 0 {
		t.Fatalf("before expiry: %d %s", r.Code, r.Stderr)
	}
	time.Sleep(time.Until(notAfter.Truncate(time.Second).Add(1500 * time.Millisecond)))
	r := testkit.Run(t, s.f.data, "healthcheck", "--config", m.ConfigPath())
	if r.Code != 1 || !strings.HasPrefix(string(r.Stderr), "unreachable: the minter's certificate expired at ") {
		t.Fatalf("after expiry: %d %s", r.Code, r.Stderr)
	}
	// /readyz, asked by a client that skips the date check, keeps its meaning.
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := c.Get(m.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"warnings":["tls_certificate_expiring"]`) {
		t.Fatalf("/readyz after expiry: %d %s", resp.StatusCode, b)
	}
}
