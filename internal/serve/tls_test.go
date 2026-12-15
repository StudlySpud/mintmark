package serve_test

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// tlsSetup is a fixture serving native TLS with a pair a test CA issued into dir.
type tlsSetup struct {
	f    *fixture
	ca   *testkit.TestCA
	dir  string
	pair testkit.TLSPair
}

func newTLSSetup(t *testing.T, o testkit.TLSOptions) *tlsSetup {
	t.Helper()
	s := &tlsSetup{f: newFixture(t), ca: testkit.NewTestCA(t), dir: t.TempDir()}
	s.pair = s.ca.Issue(t, s.dir, o)
	s.f.config += fmt.Sprintf("tls:\n  cert_file: %s\n  key_file: %s\n", s.pair.CertFile, s.pair.KeyFile)
	return s
}

func (s *tlsSetup) opts() testkit.ServeOptions {
	o := s.f.opts()
	o.CAFile = s.ca.CertFile
	return o
}

func (s *tlsSetup) start() *testkit.Minter {
	s.f.t.Helper()
	return testkit.StartServe(s.f.t, s.opts())
}

// addr is the minter's host:port.
func addr(m *testkit.Minter) string { return strings.TrimPrefix(m.URL, "https://") }

// leafOf is the hex SHA-256 of the leaf a connection was served.
func leafOf(c *tls.Conn) string {
	sum := sha256.Sum256(c.ConnectionState().PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:])
}

// served dials a new TLS connection trusting the test CA and returns the leaf it gets.
func (s *tlsSetup) served(t *testing.T, m *testkit.Minter) string {
	t.Helper()
	c := s.dial(t, m)
	defer c.Close()
	return leafOf(c)
}

func (s *tlsSetup) dial(t *testing.T, m *testkit.Minter) *tls.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", addr(m), &tls.Config{RootCAs: s.ca.Pool, ServerName: "localhost"})
	if err != nil {
		t.Fatalf("TLS dial: %v", err)
	}
	return c
}

// get sends GET path on an open connection and returns the status.
func get(t *testing.T, c net.Conn, br *bufio.Reader, path string) int {
	t.Helper()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n", path); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// noKeyInLog fails if the minter's output quotes the key file.
func noKeyInLog(t *testing.T, m *testkit.Minter, keyFiles ...string) {
	t.Helper()
	out := string(m.Output())
	if strings.Contains(out, "PRIVATE KEY") {
		t.Fatal("the log quotes a PEM key")
	}
	for _, k := range keyFiles {
		b, _ := os.ReadFile(k)
		for _, line := range strings.Split(string(b), "\n") {
			if len(line) > 8 && !strings.HasPrefix(line, "-----") && strings.Contains(out, line) {
				t.Fatal("the log quotes the key file")
			}
		}
	}
}

// TestTLS_US1_AC1_ServesHTTPSOnly: with tls set, the minter answers HTTPS, logs the serving
// certificate's subject, fingerprint and expiry before it is ready, and shows them on /readyz.
func TestTLS_US1_AC1_ServesHTTPSOnly(t *testing.T) {
	s := newTLSSetup(t, testkit.TLSOptions{})
	m := s.start()
	r := m.Do("GET", "/readyz", "", "", nil)
	want := fmt.Sprintf(`"tls":{"subject":"CN=localhost","sha256":"%s","not_after":"%s"}`, s.pair.SHA256,
		s.pair.NotAfter.UTC().Format(time.RFC3339))
	if r.Status != 200 || !strings.Contains(string(r.Body), want) || !strings.Contains(string(r.Body), `"warnings":[]`) {
		t.Fatalf("/readyz: %d %s, want %s", r.Status, r.Body, want)
	}
	lines := m.LogLines()
	loaded, ready := -1, -1
	for i, l := range lines {
		switch l["event"] {
		case "tls_loaded":
			loaded = i
			if l["subject"] != "CN=localhost" || l["sha256"] != s.pair.SHA256 || l["not_after"] != s.pair.NotAfter.UTC().Format(time.RFC3339) {
				t.Errorf("tls_loaded: %v", l)
			}
		case "ready":
			ready = i
		}
	}
	if loaded < 0 || ready < 0 || loaded > ready {
		t.Errorf("tls_loaded at %d, ready at %d", loaded, ready)
	}
	if got := s.served(t, m); got != s.pair.SHA256 {
		t.Errorf("served %s", got)
	}
	noKeyInLog(t, m, s.pair.KeyFile)
}

// TestTLS_US1_AC2_BadPairAtStart: a key readable by group or others stops the minter, naming the
// file and its mode, without opening the key; a mismatched, expired or unparsable pair stops it
// naming the cause (FR-002, FR-003).
func TestTLS_US1_AC2_BadPairAtStart(t *testing.T) {
	for name, c := range map[string]struct {
		o    testkit.TLSOptions
		want func(p testkit.TLSPair) string
	}{
		"group-readable": {testkit.TLSOptions{KeyMode: 0o640}, func(p testkit.TLSPair) string {
			return p.KeyFile + " can be read or changed by group or others (mode 0640)"
		}},
		"mismatched": {testkit.TLSOptions{MismatchedKey: true}, func(p testkit.TLSPair) string { return "does not match the certificate" }},
		"expired":    {testkit.TLSOptions{NotAfter: time.Now().Add(-time.Hour)}, func(p testkit.TLSPair) string { return "expired at" }},
		"no key":     {testkit.TLSOptions{NoKey: true}, func(p testkit.TLSPair) string { return p.KeyFile + " does not exist" }},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTLSSetup(t, c.o)
			var opens func() int
			if c.o.KeyMode != 0 {
				opens = testkit.WatchOpens(t, s.pair.KeyFile)
			}
			code, out := waitExit(t, s.opts())
			if code == 0 || !strings.Contains(out, "tls: ") || !strings.Contains(out, c.want(s.pair)) {
				t.Fatalf("exit %d:\n%s\nwant %q", code, out, c.want(s.pair))
			}
			if opens != nil && opens() != 0 {
				t.Error("the group-readable key was opened")
			}
		})
	}
}

// TestTLS_US1_AC3_RenewalNoRestart: a renewal, rewritten in place (certificate, then key) or
// swapped in by renaming new files, is picked up at the next check without a restart: new
// connections get the new leaf, a connection opened before keeps working with the old one, and
// the log says which certificate now serves (F30).
func TestTLS_US1_AC3_RenewalNoRestart(t *testing.T) {
	for _, atomic := range []bool{false, true} {
		t.Run(fmt.Sprintf("atomic=%v", atomic), func(t *testing.T) {
			s := newTLSSetup(t, testkit.TLSOptions{})
			m := s.start()
			old := s.dial(t, m)
			defer old.Close()
			br := bufio.NewReader(old)
			if get(t, old, br, "/healthz") != 200 {
				t.Fatal("first request")
			}
			renewed := s.ca.Issue(t, s.dir, testkit.TLSOptions{Atomic: atomic})
			ev := hup(t, m, "tls_reloaded")
			if ev["sha256"] != renewed.SHA256 || ev["subject"] != "CN=localhost" || ev["not_after"] != renewed.NotAfter.UTC().Format(time.RFC3339) {
				t.Fatalf("tls_reloaded: %v", ev)
			}
			if got := s.served(t, m); got != renewed.SHA256 {
				t.Errorf("a new connection got %s, want the renewed %s", got, renewed.SHA256)
			}
			if get(t, old, br, "/healthz") != 200 || leafOf(old) != s.pair.SHA256 {
				t.Error("the connection opened before the renewal stopped working or changed certificate")
			}
			if !strings.Contains(string(m.Do("GET", "/readyz", "", "", nil).Body), renewed.SHA256) {
				t.Error("/readyz does not show the renewed certificate")
			}
			if a := m.AuditLines(); len(a) == 0 || a[len(a)-1]["event"] != "tls_reloaded" {
				t.Errorf("tls_reloaded is not in audit.jsonl: %v", a)
			}
			noKeyInLog(t, m, s.pair.KeyFile)
		})
	}
}

// TestTLS_US1_AC4_BrokenReplacementKeepsOld: each kind of broken replacement is refused, logged
// once with its cause, and the previous pair keeps serving; a group-readable key is not opened.
// A good pair afterwards is picked up.
func TestTLS_US1_AC4_BrokenReplacementKeepsOld(t *testing.T) {
	s := newTLSSetup(t, testkit.TLSOptions{})
	m := s.start()
	for _, c := range []struct {
		name string
		o    testkit.TLSOptions
		junk bool
		want string
	}{
		{"mismatched", testkit.TLSOptions{MismatchedKey: true}, false, "does not match the certificate"},
		{"group-readable", testkit.TLSOptions{KeyMode: 0o644}, false, "(mode 0644)"},
		{"expired", testkit.TLSOptions{NotAfter: time.Now().Add(-time.Minute)}, false, "expired at"},
		{"not yet valid", testkit.TLSOptions{NotBefore: time.Now().Add(48 * time.Hour)}, false, "is not valid until"},
		{"unparsable", testkit.TLSOptions{}, true, "is not a PEM private key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s.ca.Issue(t, s.dir, c.o)
			if c.junk {
				if err := os.WriteFile(s.pair.KeyFile, []byte("not a key\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			opens := testkit.WatchOpens(t, s.pair.KeyFile)
			ev := hup(t, m, "tls_reload_refused")
			if r, _ := ev["reason"].(string); !strings.Contains(r, c.want) || ev["serving_sha256"] != s.pair.SHA256 {
				t.Fatalf("tls_reload_refused: %v, want %q", ev, c.want)
			}
			if c.o.KeyMode != 0 && opens() != 0 {
				t.Error("the group-readable key was opened")
			}
			if got := s.served(t, m); got != s.pair.SHA256 {
				t.Errorf("serving %s after a refused pair, want the previous %s", got, s.pair.SHA256)
			}
			// Logged once: the next check of the same files is quiet.
			n := len(m.LogLinesOf("tls_reload_refused"))
			m.Signal(syscall.SIGHUP)
			time.Sleep(time.Second)
			if got := len(m.LogLinesOf("tls_reload_refused")); got != n {
				t.Errorf("the same refused files were logged again (%d lines, want %d)", got, n)
			}
		})
	}
	good := s.ca.Issue(t, s.dir, testkit.TLSOptions{})
	if ev := hup(t, m, "tls_reloaded"); ev["sha256"] != good.SHA256 {
		t.Fatalf("tls_reloaded: %v", ev)
	}
	if got := s.served(t, m); got != good.SHA256 {
		t.Errorf("serving %s, want %s", got, good.SHA256)
	}
	noKeyInLog(t, m, s.pair.KeyFile)
}

// TestTLS_US1_AC6_PlainHTTPRefused: a plain HTTP request to the TLS listener reaches no handler
// of Mintmark's: the handshake fails and only Go's fixed refusal comes back.
func TestTLS_US1_AC6_PlainHTTPRefused(t *testing.T) {
	s := newTLSSetup(t, testkit.TLSOptions{})
	m := s.start()
	c, err := net.Dial("tcp", addr(m))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
	out, _ := io.ReadAll(c)
	if strings.Contains(string(out), "200 OK") || strings.Contains(string(out), `"ready"`) || strings.Contains(string(out), "no-store") {
		t.Fatalf("plain HTTP was answered by the minter: %q", out)
	}
	if resp, err := (&http.Client{Timeout: 10 * time.Second}).Get("http://" + addr(m) + "/healthz"); err == nil {
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("plain HTTP /healthz answered 200")
		}
	}
}

// TestTLS_FR004_GoDefaults: TLS 1.1 is refused and 1.2 and 1.3 are served, Go's defaults; the
// configuration has no setting for versions or ciphers.
func TestTLS_FR004_GoDefaults(t *testing.T) {
	s := newTLSSetup(t, testkit.TLSOptions{})
	m := s.start()
	for _, c := range []struct {
		v  uint16
		ok bool
	}{{tls.VersionTLS10, false}, {tls.VersionTLS11, false}, {tls.VersionTLS12, true}, {tls.VersionTLS13, true}} {
		conn, err := tls.Dial("tcp", addr(m), &tls.Config{RootCAs: s.ca.Pool, ServerName: "localhost", MinVersion: c.v, MaxVersion: c.v})
		if (err == nil) != c.ok {
			t.Errorf("TLS version %x: handshake error %v, want ok %v", c.v, err, c.ok)
		}
		if err == nil {
			conn.Close()
		}
	}
	for _, key := range []string{"min_version", "ciphers", "cipher_suites", "max_version"} {
		_, err := config.Parse([]byte("name: m\nrepository: a/b\ntls:\n  cert_file: /c\n  key_file: /k\n  " + key + ": x\n"))
		if err == nil {
			t.Errorf("tls.%s accepted", key)
		}
	}
}

// TestTLS_M1_NewPathsRefusedWhole: a configuration that points tls at new files whose pair fails
// is refused as a whole (FR-008): config_reload says refused with the TLS cause, once; the
// previous configuration and pair stay in force. Once the files are fixed, with the configuration
// unchanged, the next check applies both together (final review M1).
func TestTLS_M1_NewPathsRefusedWhole(t *testing.T) {
	s := newTLSSetup(t, testkit.TLSOptions{})
	m := s.start()
	dir2 := t.TempDir()
	bad := s.ca.Issue(t, dir2, testkit.TLSOptions{MismatchedKey: true})
	moved := strings.NewReplacer(s.pair.CertFile, bad.CertFile, s.pair.KeyFile, bad.KeyFile).Replace(s.f.config)
	m.WriteConfig(moved + "log:\n  level: warn\n")
	ev := hup(t, m, "config_reload")
	if r, _ := ev["reason"].(string); ev["outcome"] != "refused" || !strings.Contains(r, "does not match the certificate") ||
		ev["serving_sha256"] != s.pair.SHA256 {
		t.Fatalf("config_reload: %v, want refused for the TLS pair", ev)
	}
	if got := s.served(t, m); got != s.pair.SHA256 {
		t.Errorf("serving %s after a refused configuration, want the previous %s", got, s.pair.SHA256)
	}
	// The pair in force is not refused again: the configuration naming it is still in force.
	if len(m.LogLinesOf("tls_reload_refused")) != 0 {
		t.Errorf("the previous pair was rechecked as refused: %v", m.LogLinesOf("tls_reload_refused"))
	}
	n := len(m.LogLinesOf("config_reload"))
	m.Signal(syscall.SIGHUP)
	time.Sleep(time.Second)
	if got := len(m.LogLinesOf("config_reload")); got != n {
		t.Errorf("the same refusal was logged again (%d lines, want %d)", got, n)
	}
	// Fix the files only: the configuration's content is unchanged, and the next check applies it.
	good := s.ca.Issue(t, dir2, testkit.TLSOptions{})
	ev = hup(t, m, "config_reload")
	if ev["outcome"] != "applied" {
		t.Fatalf("config_reload after fixing the files: %v", ev)
	}
	if tl := m.WaitLog("tls_reloaded", 0, hupWait); tl["sha256"] != good.SHA256 {
		t.Fatalf("tls_reloaded: %v, want %s", tl, good.SHA256)
	}
	if got := s.served(t, m); got != good.SHA256 {
		t.Errorf("serving %s, want the new %s", got, good.SHA256)
	}
	noKeyInLog(t, m, s.pair.KeyFile, bad.KeyFile)
}
