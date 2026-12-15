package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/audit"
)

// readyzBody is the contract's /readyz shape, parsed strictly: an unknown or missing field fails.
type readyzBody struct {
	Ready  bool              `json:"ready"`
	Name   string            `json:"name"`
	Checks map[string]string `json:"checks"`
	Policy *struct {
		Path   string `json:"path"`
		Serial uint64 `json:"serial"`
		SHA256 string `json:"sha256"`
		Signer string `json:"signer"`
	} `json:"policy"`
	SopsConfig *struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Signer string `json:"signer"`
	} `json:"sops_config"`
	TLS            *json.RawMessage `json:"tls"`
	AuditFileBytes *int64           `json:"audit_file_bytes"`
	Warnings       []string         `json:"warnings"`
}

func get(s *Server, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	return w
}

// readyz requests /readyz and parses it strictly, checking the status matches ready.
func readyz(t *testing.T, s *Server) readyzBody {
	t.Helper()
	w := get(s, "/readyz")
	var b readyzBody
	dec := json.NewDecoder(bytes.NewReader(w.Body.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil || b.Checks == nil || b.Warnings == nil || b.AuditFileBytes == nil {
		t.Fatalf("/readyz body %s: %v", w.Body, err)
	}
	if want := map[bool]int{true: 200, false: 503}[b.Ready]; w.Code != want {
		t.Fatalf("/readyz %d with ready %v", w.Code, b.Ready)
	}
	if w.Header().Get("Content-Type") != "application/json; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("/readyz headers %v", w.Header())
	}
	if len(b.Checks) != 6 {
		t.Fatalf("checks %v, want the six of the contract", b.Checks)
	}
	for k, v := range b.Checks {
		if v != "ok" && v != "failing" {
			t.Fatalf("check %s is %q", k, v)
		}
	}
	return b
}

// TestHealth_US4_AC1_Healthz: /healthz is 200 "ok" whether the minter is ready or not (N13).
func TestHealth_US4_AC1_Healthz(t *testing.T) {
	ip := newInProcess(t)
	for _, state := range []string{"ready", "not ready"} {
		if state == "not ready" {
			ip.s.notReady([]string{"test: no trust"})
		}
		w := get(ip.s, "/healthz")
		if w.Code != 200 || w.Body.String() != "ok\n" || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" ||
			w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: /healthz %d %q %v", state, w.Code, w.Body, w.Header())
		}
	}
	w := httptest.NewRecorder()
	ip.s.ServeHTTP(w, httptest.NewRequest("POST", "/healthz", nil))
	if w.Code != 405 || w.Header().Get("Allow") != "GET" {
		t.Fatalf("POST /healthz: %d %v", w.Code, w.Header())
	}
}

// TestHealth_US4_AC2_ReadyzShape: /readyz in the contract's shape: ready with the loaded hashes
// and serial; 503 with the failing check named and no detail; warnings that leave it 200.
func TestHealth_US4_AC2_ReadyzShape(t *testing.T) {
	ip := newInProcess(t)
	s := ip.s
	b := readyz(t, s)
	held := s.acquireTrust()
	loaded := held.loaded
	held.release()
	if !b.Ready || b.Name != "mint-01" || b.Policy == nil || b.Policy.SHA256 != loaded.PolicyAt.SHA256 || b.Policy.Serial != loaded.Policy.Serial ||
		b.Policy.Signer != loaded.PolicyAt.Signer || b.Policy.Path != loaded.PolicyAt.Path ||
		b.SopsConfig == nil || b.SopsConfig.SHA256 != loaded.SopsAt.SHA256 || b.SopsConfig.Signer != loaded.SopsAt.Signer ||
		b.TLS != nil || len(b.Warnings) != 0 {
		t.Fatalf("ready /readyz: %+v", b)
	}
	for k, v := range b.Checks {
		if v != "ok" {
			t.Errorf("ready, but check %s is %s", k, v)
		}
	}
	// The checks are exactly checkNames, the list healthcheck names failing checks from (R3).
	if len(b.Checks) != len(checkNames) {
		t.Errorf("/readyz has %d checks, checkNames %d: %v", len(b.Checks), len(checkNames), b.Checks)
	}
	for _, n := range checkNames {
		if _, ok := b.Checks[n]; !ok {
			t.Errorf("checkNames has %q, /readyz does not", n)
		}
	}

	// Warnings: a large audit file, and a failing audit write; still 200 and ready.
	s.auditBytes.Store(auditLargeAt)
	data := s.opts.DataDir
	s.log.SetRecordDir(data)
	blocker := filepath.Join(data, audit.AuditFile)
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	s.log.Audit("info", "mint", F("outcome", "minted"))
	b = readyz(t, s)
	if !b.Ready || len(b.Warnings) != 2 || b.Warnings[0] != "audit_file_large" || b.Warnings[1] != "audit_write_failing" ||
		*b.AuditFileBytes != auditLargeAt {
		t.Fatalf("with warnings: %+v", b)
	}
	os.Remove(blocker)
	s.log.Audit("info", "mint", F("outcome", "minted"))
	s.auditBytes.Store(10)
	if b = readyz(t, s); len(b.Warnings) != 0 {
		t.Fatalf("warnings not cleared after a good write: %v", b.Warnings)
	}

	// The token store unreadable: token_store failing, seen by the reload loop's pass.
	store := filepath.Join(data, "tokens.json")
	orig, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(store, []byte("not a token store\n"), 0o600)
	s.readAdmin()
	if b = readyz(t, s); b.Ready || b.Checks["token_store"] != "failing" || b.Checks["policy"] != "ok" {
		t.Fatalf("token store unreadable: %+v", b)
	}
	os.WriteFile(store, orig, 0o600)
	s.readAdmin()
	if b = readyz(t, s); !b.Ready {
		t.Fatalf("token store readable again: %+v", b)
	}

	// No operator keys: no trust, operator_keys, policy and recipients failing, no policy shown.
	os.Remove(filepath.Join(data, operatorSignersFile))
	s.loadTrust()
	b = readyz(t, s)
	if b.Ready || b.Checks["operator_keys"] != "failing" || b.Checks["policy"] != "failing" || b.Checks["recipients"] != "failing" ||
		b.Checks["config"] != "ok" || b.Checks["signing_key"] != "ok" || b.Policy != nil || b.SopsConfig != nil {
		t.Fatalf("no operator keys: %+v", b)
	}
	// A policy problem with the keys in place: operator_keys ok, policy failing.
	ip.writeSigners(t)
	os.WriteFile(s.opts.Policy+".sig", []byte("not a signature"), 0o600)
	s.loadTrust()
	if b = readyz(t, s); b.Ready || b.Checks["operator_keys"] != "ok" || b.Checks["policy"] != "failing" {
		t.Fatalf("bad policy signature: %+v", b)
	}
}

// TestHealth_N16_Cheap: 1,000 polls, each under 50 ms, take no request slot and touch no limit,
// and still answer while every slot is held (N16, research R3).
func TestHealth_N16_Cheap(t *testing.T) {
	ip := newInProcess(t)
	s := ip.s
	for i := 0; i < maxRequests; i++ {
		s.slots <- struct{}{}
	}
	for i := 0; i < 1000; i++ {
		path := []string{"/healthz", "/readyz"}[i%2]
		start := time.Now()
		w := get(s, path)
		if d := time.Since(start); d > 50*time.Millisecond {
			t.Fatalf("%s took %s", path, d)
		}
		if w.Code != 200 {
			t.Fatalf("%s with every slot held: %d", path, w.Code)
		}
	}
	if a, tk := s.limits.sizes(); a != 0 || tk != 0 {
		t.Errorf("health polls touched the limits: %d address and %d token limiters", a, tk)
	}
	if n := len(logEvents(t, ip.logs.String(), "attempt")); n != 0 {
		t.Errorf("health polls recorded %d attempts", n)
	}
}

// TestHealthcheck_AllInterfaces: a minter listening on all interfaces is asked on loopback,
// IPv4 or IPv6 as the listen address says; one bound to a specific address is asked there
// (phase 6 review L1).
func TestHealthcheck_AllInterfaces(t *testing.T) {
	for listen, want := range map[string]string{
		":8080": "127.0.0.1:8080", "0.0.0.0:8080": "127.0.0.1:8080", "[::]:8080": "[::1]:8080",
		"[2001:db8::1]:9": "[2001:db8::1]:9", "192.0.2.4:9": "192.0.2.4:9", "mint.example.com:9": "127.0.0.1:9",
		"127.0.0.2:9": "127.0.0.2:9", "[::ffff:192.0.2.4]:9": "[::ffff:192.0.2.4]:9",
	} {
		if got, err := loopbackAddr(listen); err != nil || got != want {
			t.Errorf("listen %s: %s %v, want %s", listen, got, err, want)
		}
	}
	ip, addr := served(t)
	_, port, _ := net.SplitHostPort(addr)
	cfg := filepath.Join(t.TempDir(), "mintmark.yaml")
	text := "name: mint-01\nrepository: acme/infra\nlisten: \"0.0.0.0:" + port + "\"\n"
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if ready, line := Healthcheck(context.Background(), cfg, 5*time.Second); !ready || line != "ready" {
		t.Fatalf("all interfaces: %v %q\n%s", ready, line, ip.logs.String())
	}

	// Bound to one specific address, 127.0.0.2 (on Linux the whole of 127/8 is loopback): it does
	// not answer on 127.0.0.1, so the healthcheck must ask 127.0.0.2.
	ip2, addr2 := servedOn(t, "127.0.0.2:0")
	cfg2 := filepath.Join(t.TempDir(), "mintmark.yaml")
	if err := os.WriteFile(cfg2, []byte("name: mint-01\nrepository: acme/infra\nlisten: \""+addr2+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ready, line := Healthcheck(context.Background(), cfg2, 5*time.Second); !ready || line != "ready" {
		t.Fatalf("specific address %s: %v %q\n%s", addr2, ready, line, ip2.logs.String())
	}
}

// writeSigners restores the operator_signers file the in-process minter started with.
func (ip *inProcess) writeSigners(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(ip.s.opts.DataDir, operatorSignersFile), ip.signers, 0o600); err != nil {
		t.Fatal(err)
	}
}
