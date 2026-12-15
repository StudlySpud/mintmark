package serve_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// authenticated reports whether the minter took the token: anything but the one 401.
func authenticated(t *testing.T, m *testkit.Minter, tok string) bool {
	t.Helper()
	r := m.Mint(tok, []byte(`{}`))
	switch r.Status {
	case http.StatusUnauthorized:
		return false
	case http.StatusServiceUnavailable:
		t.Fatalf("mint: 503, the minter is not ready:\n%s", m.Output())
	case http.StatusTooManyRequests:
		t.Fatalf("mint: 429, a limit refused the request before its token was judged:\n%s", m.Output())
	}
	return true
}

func idOf(t *testing.T, tok string) string {
	t.Helper()
	id, ok := tokens.ParseToken(tok)
	if !ok {
		t.Fatal("not a token")
	}
	return id
}

// TestServe_F24_RevokeNextRequest: US3 scenario 5. A token revoked while the minter runs is
// refused from the very next request, with no restart.
func TestServe_F24_RevokeNextRequest(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	other := f.createToken("agent-other", "--hosts", "app-host-01")
	if !authenticated(t, m, tok) {
		t.Fatalf("a new token was refused:\n%s", m.Output())
	}
	if res := f.tokenRun("revoke", idOf(t, tok)); res.Code != 0 {
		t.Fatalf("revoke: exit %d\n%s", res.Code, res.Stderr)
	}
	if authenticated(t, m, tok) {
		t.Fatal("a revoked token was accepted on the next request (F24)")
	}
	if !authenticated(t, m, other) {
		t.Fatal("revoking one token refused another")
	}
}

// TestServe_F24_RevokeAllSurvivesRestart: US3 scenario 6. The emergency stop refuses every
// token at once, and still does after a restart; a token created afterwards works.
func TestServe_F24_RevokeAllSurvivesRestart(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	a := f.createToken("agent-a", "--hosts", "app-host-01")
	b := f.createToken("agent-b", "--hosts", "app-host-01", "--no-expiry")
	if !authenticated(t, m, a) || !authenticated(t, m, b) {
		t.Fatal("new tokens refused")
	}
	if res := f.tokenRun("revoke", "--all", "--yes"); res.Code != 0 || !strings.Contains(string(res.Stdout), "revoked 2 tokens") {
		t.Fatalf("revoke --all: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	for _, tok := range []string{a, b} {
		if authenticated(t, m, tok) {
			t.Fatal("a token was accepted after revoke --all (F24)")
		}
	}
	if code := m.Stop(); code != 0 {
		t.Fatalf("stop: %d", code)
	}
	m2 := f.start()
	for _, tok := range []string{a, b} {
		if authenticated(t, m2, tok) {
			t.Fatal("a revoked token was accepted after a restart")
		}
	}
	c := f.createToken("agent-c", "--hosts", "app-host-01")
	if !authenticated(t, m2, c) {
		t.Fatal("a token created after the emergency stop was refused")
	}
}

// TestServe_F23_Expired: a token past its expiry is refused, by the clock alone.
func TestServe_F23_Expired(t *testing.T) {
	f := newFixture(t)
	past := f.storeToken("agent-past", func(t *tokens.Token) {
		e := t.Created.Add(time.Minute)
		t.Expires = &e
	})
	soon := tokens.Time(time.Now().Add(3 * time.Second))
	expiring := f.storeToken("agent-soon", func(t *tokens.Token) { t.Expires = &soon })
	m := f.start()
	if authenticated(t, m, past) {
		t.Error("an expired token was accepted (F23)")
	}
	if !authenticated(t, m, expiring) {
		t.Fatal("a token not yet expired was refused")
	}
	time.Sleep(time.Until(soon) + 100*time.Millisecond)
	if authenticated(t, m, expiring) {
		t.Error("a token was accepted after it expired (F23)")
	}
}

// TestServe_5_4_OneUnauthorizedForAll: US2 scenario 1. Every way a token can fail gets the same
// 401, byte for byte apart from the request id, so a caller learns nothing about why. The log
// says why, and never holds a token.
func TestServe_5_4_OneUnauthorizedForAll(t *testing.T) {
	f := newFixture(t)
	// More failures allowed than the cases below, so the address gate never shuts and the good
	// token is judged on its own (phase 5 final check F1).
	f.config += "limits:\n  auth_failures_per_ip_per_minute: 100\n"
	good := f.storeToken("agent-good", nil)
	revoked := f.storeToken("agent-revoked", func(t *tokens.Token) { r := t.Created.Add(time.Minute); t.Revoked = &r })
	expired := f.storeToken("agent-expired", func(t *tokens.Token) { e := t.Created.Add(time.Minute); t.Expires = &e })
	wrongSecret := good[:len(good)-1] + map[bool]string{true: "B", false: "A"}[strings.HasSuffix(good, "A")]
	_, unknown, _, _ := tokens.New()
	testkit.RegisterValue(t, unknown)
	m := f.start()
	cases := []struct {
		name    string
		headers []string
	}{
		{"no header", nil},
		{"another scheme", []string{"Basic " + good}},
		{"lower-case scheme", []string{"bearer " + good}},
		{"two spaces", []string{"Bearer  " + good}},
		{"two headers", []string{"Bearer " + good, "Bearer " + good}},
		{"malformed token", []string{"Bearer " + good[:len(good)-1]}},
		{"unknown id", []string{"Bearer " + unknown}},
		{"wrong secret", []string{"Bearer " + wrongSecret}},
		{"revoked", []string{"Bearer " + revoked}},
		{"expired", []string{"Bearer " + expired}},
	}
	var want string
	for _, c := range cases {
		req, err := http.NewRequest(http.MethodPost, m.URL+"/v1/mint", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for _, h := range c.headers {
			req.Header.Add("Authorization", h)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]string
		err = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("%s: body is not JSON", c.name)
		}
		if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != "Bearer" || body["request_id"] == "" {
			t.Errorf("%s: %d %v %v, want 401 with WWW-Authenticate: Bearer", c.name, resp.StatusCode, resp.Header, body)
		}
		delete(body, "request_id")
		got, _ := json.Marshal(body)
		if want == "" {
			want = string(got)
		} else if string(got) != want {
			t.Errorf("%s: body %s differs from %s (5.4: one response for every failure)", c.name, got, want)
		}
	}
	if want != `{"detail":"missing or invalid token","error":"unauthorized"}` {
		t.Errorf("401 body %s", want)
	}
	if r := m.Mint(good, []byte(oneSecret)); r.Status != http.StatusCreated {
		t.Fatalf("the good token did not mint: %d %s", r.Status, r.Body)
	}
	m.WaitEvents("mint", 1)
	m.WaitEvents("attempt", len(cases))
	// Each refusal is one refused attempt (milestone 5 FR-016), on stdout and in attempts.jsonl,
	// never a mint line.
	refused := 0
	for _, l := range logLines(t, m, "attempt") {
		if l["error"] == "unauthorized" {
			refused++
			if l["reason"] == "" || l["request_id"] == nil || l["path"] != "/v1/mint" {
				t.Errorf("a refusal logged without its reason, request id or path: %v", l)
			}
		}
	}
	if refused != len(cases) || len(m.AttemptLines()) != len(cases) {
		t.Errorf("%d attempt lines, %d in attempts.jsonl, for %d refused requests (N18: one each):\n%s", refused, len(m.AttemptLines()), len(cases), m.Output())
	}
	for _, l := range logLines(t, m, "mint") {
		if l["error"] == "unauthorized" {
			t.Errorf("a refused attempt logged as a mint: %v", l)
		}
	}
	m.Stop()
	out := m.Output()
	for _, tok := range []string{good, revoked, expired, wrongSecret, unknown} {
		if strings.Contains(string(out), tok[len("mmk_tok_0000000000000000000000_"):]) {
			t.Fatal("a token's secret part is in the log")
		}
	}
}

// TestServe_F26_LastUsedWritten: a token's last use reaches token-usage.json by shutdown, and
// token list shows it; an unused token shows never.
func TestServe_F26_LastUsedWritten(t *testing.T) {
	f := newFixture(t)
	used := f.storeToken("agent-used", nil)
	f.storeToken("agent-unused", nil)
	m := f.start()
	before := tokens.Time(time.Now())
	if !authenticated(t, m, used) {
		t.Fatal("token refused")
	}
	if code := m.Stop(); code != 0 {
		t.Fatalf("stop: %d", code)
	}
	u, err := tokens.ReadUsage(f.data)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := u[idOf(t, used)]; !ok || got.Before(before) || len(u) != 1 {
		t.Fatalf("token-usage.json: %v; want only the used token, at or after %s", u, before)
	}
	fi, err := os.Stat(filepath.Join(f.data, tokens.UsageFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token-usage.json: %v, mode %v; want 0600", err, fi.Mode())
	}
	res := f.tokenRun("list", "--json")
	var list []map[string]any
	if err := json.Unmarshal(res.Stdout, &list); err != nil || len(list) != 2 {
		t.Fatalf("list --json: %v\n%s", err, res.Stdout)
	}
	if list[0]["last_used"] == nil || list[1]["last_used"] != nil {
		t.Errorf("list: last_used %v and %v; want a time, then null", list[0]["last_used"], list[1]["last_used"])
	}
}

// TestServe_TokenStoreUnreadableNotReady: a token store that cannot be read while the minter
// runs makes every mint 503 not_ready, logged once; fixed, it is used again at once.
func TestServe_TokenStoreUnreadableNotReady(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent", nil)
	m := f.start()
	if !authenticated(t, m, tok) {
		t.Fatal("token refused")
	}
	path := filepath.Join(f.data, tokens.StoreFile)
	good := mustRead(t, path)
	writeReplace(t, path, []byte(`{"version":1,"tokens":[`))
	for i := 0; i < 2; i++ {
		if r := m.Mint(tok, []byte(`{}`)); r.Status != 503 || !strings.Contains(string(r.Body), `"error":"not_ready"`) {
			t.Fatalf("mint with the store unreadable: %d %s, want 503 not_ready", r.Status, r.Body)
		}
	}
	if n := m.WaitEvents("token_store_unreadable", 1); n != 1 {
		t.Errorf("%d token_store_unreadable lines, want 1:\n%s", n, m.Output())
	}
	writeReplace(t, path, good)
	if !authenticated(t, m, tok) {
		t.Fatal("token refused after the store was restored")
	}
	if n := m.WaitEvents("token_store_readable", 1); n != 1 {
		t.Errorf("%d token_store_readable lines, want 1", n)
	}
	if string(mustRead(t, path)) != string(good) {
		t.Error("the minter rewrote tokens.json")
	}
}

// TestServe_TokenStoreWritableRefused: a token store others can write is not trusted: anyone
// who can write it could add a token (Phase 5 review L2).
func TestServe_TokenStoreWritableRefused(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent", nil)
	m := f.start()
	if !authenticated(t, m, tok) {
		t.Fatal("token refused")
	}
	path := filepath.Join(f.data, tokens.StoreFile)
	// A chmod in place, then a restore with the wrong mode: both refused.
	if err := os.Chmod(path, 0o620); err != nil {
		t.Fatal(err)
	}
	if r := m.Mint(tok, []byte(`{}`)); r.Status != 503 {
		t.Fatalf("mint with a group-writable store: %d %s, want 503", r.Status, r.Body)
	}
	writeReplaceMode(t, path, mustRead(t, path), 0o666)
	if r := m.Mint(tok, []byte(`{}`)); r.Status != 503 {
		t.Fatalf("mint with a world-writable store: %d %s, want 503", r.Status, r.Body)
	}
	m.WaitEvents("token_store_unreadable", 2)
	lines := logLines(t, m, "token_store_unreadable")
	if len(lines) != 2 || !strings.Contains(asString(lines[0]["reason"]), "chmod 600") ||
		!strings.Contains(asString(lines[0]["action"]), "revoke again") {
		t.Fatalf("token_store_unreadable: %v", lines)
	}
}

// TestServe_TokenStoreMovedAside: with no backup, moving the broken store aside makes the
// minter use an empty store at once: ready, every old token refused, new tokens accepted.
func TestServe_TokenStoreMovedAside(t *testing.T) {
	f := newFixture(t)
	old := f.storeToken("agent", nil)
	path := filepath.Join(f.data, tokens.StoreFile)
	m := f.start()
	writeReplace(t, path, []byte(`{"version":1,"tokens":[`))
	if r := m.Mint(old, []byte(`{}`)); r.Status != 503 {
		t.Fatalf("broken store: %d, want 503", r.Status)
	}
	if err := os.Rename(path, path+".broken"); err != nil {
		t.Fatal(err)
	}
	if authenticated(t, m, old) {
		t.Fatal("an old token was accepted after the store was moved aside")
	}
	fresh := f.createToken("agent", "--hosts", "app-host-01")
	if !authenticated(t, m, fresh) {
		t.Fatal("a token issued into the fresh store was refused")
	}
}

// TestServe_TokenStoreUnreadableAtStart: an unreadable store at startup is logged then.
func TestServe_TokenStoreUnreadableAtStart(t *testing.T) {
	f := newFixture(t)
	writeReplace(t, filepath.Join(f.data, tokens.StoreFile), []byte(`not json`))
	m := f.start()
	if n := m.WaitEvents("token_store_unreadable", 1); n != 1 {
		t.Errorf("%d token_store_unreadable lines at startup, want 1:\n%s", n, m.Output())
	}
}

// writeReplace replaces path atomically, as the token commands do.
func writeReplace(t *testing.T, path string, data []byte) {
	t.Helper()
	writeReplaceMode(t, path, data, 0o600)
}

func writeReplaceMode(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	tmp := path + ".test-tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tmp, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// TestServe_F25_RotateNextRequest: after token rotate, a running minter refuses the old token
// from the next request and accepts the new one, under the same name.
func TestServe_F25_RotateNextRequest(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	old := f.createToken("agent-cloud", "--hosts", "app-host-01")
	if !authenticated(t, m, old) {
		t.Fatal("new token refused")
	}
	res := testkit.Run(t, f.data, "token", "rotate", "--config", f.configFile(), "--policy", f.repo.Path(".mintmark/policy.yaml"),
		"--sops-config", f.repo.Path(".sops.yaml"), "--data-dir", f.data, "agent-cloud")
	fresh := strings.TrimSpace(string(res.Stdout))
	if res.Code != 0 || !tokens.Grammar.MatchString(fresh) {
		t.Fatalf("rotate: exit %d\n%s", res.Code, res.Stderr)
	}
	testkit.RegisterValue(t, fresh)
	if authenticated(t, m, old) {
		t.Fatal("the rotated-out token was accepted")
	}
	if !authenticated(t, m, fresh) {
		t.Fatal("the new token was refused")
	}
}
