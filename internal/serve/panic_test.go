package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/mint"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// TestMint_N18_PanicIsOneMintLine: phase 6 review L3. A panic while minting is answered 500 and
// logged as exactly one JSON mint line, outcome failed with the fixed cause "panic": never the
// panic's value or a stack trace, which could hold anything (N2, N17, N18).
func TestMint_N18_PanicIsOneMintLine(t *testing.T) {
	_, r1 := testkit.NewAgeKey(t, true)
	rules, err := sopsrules.Load([]byte("creation_rules:\n  - path_regex: '^hosts/app-host-01/'\n    age: '" + r1 + "'\n"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rules.Close() })
	dir := t.TempDir()
	id, tok, hash, err := tokens.New()
	if err != nil {
		t.Fatal(err)
	}
	testkit.RegisterValue(t, tok)
	if err := tokens.Update(dir, func(s *tokens.Store) error {
		s.Tokens = append(s.Tokens, tokens.Token{ID: id, Name: "agent-cloud", SHA256: hash, Hosts: []string{"app-host-01"},
			Created: tokens.Time(time.Now())})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log := NewLogger(&logs, config.LevelInfo)
	s := newServer(log)
	s.tokens, s.usage = tokens.NewCache(dir), newUsageRecorder(dir, log)
	s.cfg.Store(&config.Config{Name: "mint-01", Limits: config.Limits{PerTokenPerMinute: 30, GlobalPerMinute: 120, AuthFailuresPerIPPerMinute: 10}})
	s.swapTrust(newTrustRef(&policy.Loaded{Rules: rules, Policy: &policy.Policy{Hosts: []policy.Host{{Name: "app-host-01", SopsConfig: true}},
		PathTemplate: "hosts/{host}/secrets/{service}/{name}.env.sops"}}))
	canary := testkit.Canary("panic")
	mintFiles = func(context.Context, mint.Minting, *mint.Request) ([]mint.File, error) { panic("boom " + canary) }
	t.Cleanup(func() { mintFiles = mint.Mint })

	req := httptest.NewRequest("POST", "/v1/mint", strings.NewReader(
		`{"host":"app-host-01","service":"myapp","secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)

	var body map[string]string
	if w.Code != http.StatusInternalServerError || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] != "internal" {
		t.Fatalf("response: %d %s", w.Code, w.Body)
	}
	var mints []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var v map[string]any
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatalf("log line is not JSON: %q", l)
		}
		if v["event"] == "mint" {
			mints = append(mints, v)
		}
	}
	if len(mints) != 1 || mints[0]["outcome"] != "failed" || mints[0]["cause"] != "panic" {
		t.Fatalf("mint lines: %v", mints)
	}
	if strings.Contains(logs.String(), canary) || strings.Contains(logs.String(), "boom") {
		t.Fatalf("the panic's value reached the log:\n%s", logs.String())
	}
}

// TestServe_N17_HTTPErrorLogIsJSON: net/http's own error lines, through the minter's own
// http.Server (phase 6 re-review R4), become one fixed JSON event.
func TestServe_N17_HTTPErrorLogIsJSON(t *testing.T) {
	var logs bytes.Buffer
	s := &Server{log: NewLogger(&logs, config.LevelInfo)}
	srv := s.httpServer()
	if srv.ErrorLog == nil {
		t.Fatal("the http.Server has no ErrorLog: net/http would print plain text to stderr")
	}
	canary := testkit.Canary("httperr")
	srv.ErrorLog.Printf("http: TLS handshake error from 127.0.0.1: %s", canary)
	var v map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &v); err != nil || v["event"] != "http_error" || strings.Contains(logs.String(), canary) {
		t.Fatalf("log: %s", logs.String())
	}
}
