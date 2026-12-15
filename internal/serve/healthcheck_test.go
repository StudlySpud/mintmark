package serve_test

import (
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
	m.Stop()
	if r := hc("--config", m.ConfigPath(), "--timeout", "2s"); r.Code != 1 || !strings.HasPrefix(string(r.Stderr), "not ready") {
		t.Fatalf("nothing answering: %d %s", r.Code, r.Stderr)
	}

	g := newFixture(t)
	os.Remove(filepath.Join(g.data, "operator_signers"))
	n := g.start()
	if r := testkit.Run(t, g.data, "healthcheck", "--config", n.ConfigPath()); r.Code != 1 || !strings.Contains(string(r.Stderr), "503") {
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
	if r := hc(p); r.Code != 1 || !strings.Contains(string(r.Stderr), "a certificate other than the configured cert_file") {
		t.Fatalf("another certificate: %d %s", r.Code, r.Stderr)
	}
}
