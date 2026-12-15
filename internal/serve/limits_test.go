package serve

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/clock"
	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// junkToken is in the token grammar but in no store.
const junkToken = "mmk_tok_abcdefghijklmnopqrstuv_" + "0123456789012345678901234567890123456789012"

const dryRunReq = `{"host":"app-host-01","service":"myapp","dry_run":true,"secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`

// limited is an in-process minter on a fake clock with the given limits and trusted proxies,
// for the rate limit tests: requests are dry runs, so they pass every limit and stop before
// minting.
type limited struct {
	*inProcess
	fc *clock.Fake
}

func newLimited(t *testing.T, lim config.Limits, proxies ...string) *limited {
	t.Helper()
	ip := newInProcess(t)
	fc := clock.NewFake(time.Date(2026, 12, 15, 10, 0, 30, 0, time.UTC))
	ip.s.clock = fc
	cfg := *ip.s.config()
	cfg.Limits = lim
	for _, p := range proxies {
		cfg.TrustedProxies = append(cfg.TrustedProxies, netip.MustParsePrefix(p))
	}
	ip.s.cfg.Store(&cfg)
	return &limited{ip, fc}
}

// addToken stores another active token for app-host-01 and returns it.
func (l *limited) addToken(t *testing.T, name string) string {
	t.Helper()
	id, tok, hash, err := tokens.New()
	if err != nil {
		t.Fatal(err)
	}
	testkit.RegisterValue(t, tok)
	if err := tokens.Update(l.s.opts.DataDir, func(st *tokens.Store) error {
		st.Tokens = append(st.Tokens, tokens.Token{ID: id, Name: name, SHA256: hash, Hosts: []string{"app-host-01"},
			Created: tokens.Time(time.Now().Add(-time.Hour))})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return tok
}

// do sends a dry-run mint with tok ("" for none) from remote (an address and port), with extra
// headers, and returns the response.
func (l *limited) do(tok, remote string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/v1/mint", strings.NewReader(dryRunReq))
	req.RemoteAddr = remote
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Add(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	l.s.ServeHTTP(w, req)
	return w
}

// want429 checks a 429 rate_limited with a whole-second Retry-After of at least 1, and returns it.
func want429(t *testing.T, w *httptest.ResponseRecorder, what string) int {
	t.Helper()
	var body map[string]string
	if w.Code != http.StatusTooManyRequests || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] != "rate_limited" ||
		body["detail"] != "too many requests; retry later" {
		t.Fatalf("%s: %d %s, want 429 rate_limited", what, w.Code, w.Body)
	}
	ra, err := strconv.Atoi(w.Header().Get("Retry-After"))
	if err != nil || ra < 1 {
		t.Fatalf("%s: Retry-After %q, want whole seconds >= 1", what, w.Header().Get("Retry-After"))
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: 429 without Cache-Control: no-store", what)
	}
	return ra
}

func wantOK(t *testing.T, w *httptest.ResponseRecorder, what string) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("%s: %d %s, want 200", what, w.Code, w.Body)
	}
}

var defaultLimits = config.Limits{PerTokenPerMinute: 30, GlobalPerMinute: 120, AuthFailuresPerIPPerMinute: 10}

// TestLimits_US2_AC1_PerToken: a token's 31st request in a minute gets 429 with Retry-After, and
// is logged as a refused mint; another token is unaffected; the bucket refills with time.
func TestLimits_US2_AC1_PerToken(t *testing.T) {
	l := newLimited(t, defaultLimits)
	other := l.addToken(t, "other")
	for i := 0; i < 30; i++ {
		wantOK(t, l.do(l.tok, "192.0.2.1:1000"), fmt.Sprintf("request %d", i+1))
	}
	ra := want429(t, l.do(l.tok, "192.0.2.1:1000"), "31st request")
	if ra != 2 { // 30 a minute: one more in 2 s
		t.Errorf("Retry-After %d, want 2", ra)
	}
	wantOK(t, l.do(other, "192.0.2.1:1000"), "another token")
	var refused int
	for _, e := range logEvents(t, l.logs.String(), "mint") {
		if e["outcome"] == "refused" && e["error"] == "rate_limited" && e["token_name"] == "agent" {
			refused++
		}
	}
	if refused != 1 {
		t.Errorf("%d refused rate_limited mint lines, want 1:\n%s", refused, l.logs.String())
	}
	l.fc.Advance(2 * time.Second)
	wantOK(t, l.do(l.tok, "192.0.2.1:1000"), "after Retry-After")
}

// TestLimits_US2_AC2_Global: past global_per_minute every token gets 429; a token refused by
// its own limit does not use up the global budget.
func TestLimits_US2_AC2_Global(t *testing.T) {
	l := newLimited(t, config.Limits{PerTokenPerMinute: 3, GlobalPerMinute: 5, AuthFailuresPerIPPerMinute: 10})
	a, b := l.tok, l.addToken(t, "b")
	for i := 0; i < 3; i++ {
		wantOK(t, l.do(a, "192.0.2.1:1"), "a")
	}
	for i := 0; i < 10; i++ { // over a's own limit: must not draw on the global bucket
		want429(t, l.do(a, "192.0.2.1:1"), "a over its limit")
	}
	wantOK(t, l.do(b, "192.0.2.2:1"), "b 1")
	wantOK(t, l.do(b, "192.0.2.2:1"), "b 2")
	ra := want429(t, l.do(b, "192.0.2.2:1"), "b past the global limit")
	if ra != 12 { // 5 a minute: one more in 12 s
		t.Errorf("Retry-After %d, want 12", ra)
	}
	c := l.addToken(t, "c")
	want429(t, l.do(c, "192.0.2.3:1"), "a fresh token past the global limit")
}

// TestLimits_US2_AC3_AuthFailureGateBeforeToken: after auth_failures_per_ip_per_minute failures
// from one address, every request from it presenting a token gets 429, a valid token included,
// and its token is not looked at; other addresses are unaffected; the bucket refills.
func TestLimits_US2_AC3_AuthFailureGateBeforeToken(t *testing.T) {
	l := newLimited(t, defaultLimits)
	for i := 0; i < 10; i++ {
		if w := l.do(junkToken, "198.51.100.7:4000"); w.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i+1, w.Code)
		}
	}
	ra := want429(t, l.do(l.tok, "198.51.100.7:4001"), "a valid token from the blocked address")
	if ra != 6 { // 10 a minute: one more in 6 s
		t.Errorf("Retry-After %d, want 6", ra)
	}
	// Not compared: a token whose store entry would fail is answered the same, and nothing about
	// it reaches the log.
	want429(t, l.do(junkToken, "198.51.100.7:4002"), "a junk token from the blocked address")
	if n := strings.Count(l.logs.String(), "unknown token id"); n != 10 {
		t.Errorf("%d unknown-token lines, want the 10 before the gate closed", n)
	}
	wantOK(t, l.do(l.tok, "198.51.100.8:4000"), "another address")
	// A request without a token on the same route is not gated (it presents nothing to guess).
	if w := l.do("", "198.51.100.7:4003"); w.Code != http.StatusUnauthorized {
		t.Errorf("no token from the blocked address: %d, want 401", w.Code)
	}
	// That 401 is one more failure, so the bucket owes one: two refills of 6 s reopen the gate.
	if ra := want429(t, l.do(l.tok, "198.51.100.7:4004"), "after the extra failure"); ra != 12 {
		t.Errorf("Retry-After %d after a failure past the limit, want 12", ra)
	}
	l.fc.Advance(12 * time.Second)
	wantOK(t, l.do(l.tok, "198.51.100.7:4004"), "after Retry-After")
	// Past the address's 10 single attempt lines, the gate's 429s are counted into its summary.
	l.s.writeSummaries(l.s.attempts.Flush(l.fc.Now().Add(time.Minute)))
	var gated float64
	for _, e := range logEvents(t, l.logs.String(), "attempts_summary") {
		if e["client"] == "198.51.100.7" {
			gated, _ = e["errors"].(map[string]any)["rate_limited"].(float64)
		}
	}
	if gated != 3 {
		t.Errorf("the gate's 429s were not recorded as attempts:\n%s", l.logs.String())
	}
}

// TestLimits_US2_AC4_ForwardedAddressCounts: behind a trusted proxy the forwarded client is
// counted and logged; from an untrusted peer the header is ignored and the peer counts.
func TestLimits_US2_AC4_ForwardedAddressCounts(t *testing.T) {
	l := newLimited(t, config.Limits{PerTokenPerMinute: 30, GlobalPerMinute: 120, AuthFailuresPerIPPerMinute: 2}, "10.0.0.0/24")
	proxy := "10.0.0.5:443"
	for i := 0; i < 2; i++ {
		l.do(junkToken, proxy, "X-Forwarded-For", "203.0.113.9")
	}
	want429(t, l.do(l.tok, proxy, "X-Forwarded-For", "203.0.113.9"), "the forwarded client, blocked")
	wantOK(t, l.do(l.tok, proxy, "X-Forwarded-For", "203.0.113.10"), "another client through the same proxy")
	wantOK(t, l.do(l.tok, proxy), "the proxy itself")
	// An untrusted peer naming the blocked client is counted as itself.
	wantOK(t, l.do(l.tok, "192.0.2.50:1", "X-Forwarded-For", "203.0.113.9"), "untrusted peer")
	var clients []string
	for _, e := range logEvents(t, l.logs.String(), "mint") {
		clients = append(clients, fmt.Sprint(e["client"]))
	}
	want := []string{"203.0.113.10", "10.0.0.5", "192.0.2.50"}
	if strings.Join(clients, ",") != strings.Join(want, ",") {
		t.Errorf("mint clients %v, want %v", clients, want)
	}
}

// TestLimits_R2_IPv6GroupedBy64: IPv6 failures count per /64, so a fresh address in the same /64
// does not get a fresh budget; another /64 does.
func TestLimits_R2_IPv6GroupedBy64(t *testing.T) {
	l := newLimited(t, config.Limits{PerTokenPerMinute: 30, GlobalPerMinute: 120, AuthFailuresPerIPPerMinute: 3})
	for i := 1; i <= 3; i++ {
		l.do(junkToken, fmt.Sprintf("[2001:db8:1:2::%x]:1", i))
	}
	want429(t, l.do(l.tok, "[2001:db8:1:2:ffff::1]:1"), "another address in the same /64")
	wantOK(t, l.do(l.tok, "[2001:db8:1:3::1]:1"), "the next /64")
	// An IPv4-mapped peer counts as its IPv4 address.
	for i := 0; i < 3; i++ {
		l.do(junkToken, "[::ffff:192.0.2.77]:1")
	}
	want429(t, l.do(l.tok, "192.0.2.77:1"), "the IPv4 form of a blocked mapped address")
}

// TestLimits_R2_AddressMapBounded: a spray of addresses never holds more than maxAddrLimiters
// buckets; past it, a new address gets none and is never blocked, however many fail (phase 5
// review M1), while a known address is still blocked by its own failures; full buckets are swept
// after a minute, and idle token limiters after ten.
func TestLimits_R2_AddressMapBounded(t *testing.T) {
	ls := newLimiters()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	lim := config.Limits{PerTokenPerMinute: 30, GlobalPerMinute: 120, AuthFailuresPerIPPerMinute: 2}
	for i := 0; i < maxAddrLimiters+500; i++ {
		ls.authFailed(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), lim, now)
	}
	if a, _ := ls.sizes(); a != maxAddrLimiters {
		t.Fatalf("%d address buckets, want %d", a, maxAddrLimiters)
	}
	// The 500 past the bound, and a new address failing many times, are not limited per address,
	// and above all a client that never failed is not blocked by them.
	for i := 0; i < 50; i++ {
		ls.authFailed("192.0.2.9", lim, now)
	}
	for _, a := range []string{"192.0.2.1", "192.0.2.9", "10.0.39.15"} {
		if _, blocked := ls.addressBlocked(a, lim, now); blocked {
			t.Errorf("%s, with no bucket of its own, was blocked", a)
		}
	}
	if _, blocked := ls.addressBlocked("10.0.0.0", lim, now); blocked {
		t.Error("a known address with a token left was gated")
	}
	ls.authFailed("10.0.0.0", lim, now)
	if _, blocked := ls.addressBlocked("10.0.0.0", lim, now); !blocked {
		t.Error("a known address was not blocked by its own failures while the map was full")
	}
	ls.tokenAllowed("tok-1", lim, now)
	now = now.Add(2 * time.Minute) // every bucket full again
	ls.authFailed("192.0.2.2", lim, now)
	if a, tk := ls.sizes(); a != 1 || tk != 1 {
		t.Fatalf("after the sweep %d address buckets and %d token limiters, want 1 and 1", a, tk)
	}
	now = now.Add(10 * time.Minute)
	ls.authFailed("192.0.2.3", lim, now)
	if _, tk := ls.sizes(); tk != 0 {
		t.Errorf("an idle token limiter was kept: %d", tk)
	}
}

// TestLimits_Reload_AppliesNewLimits: a reload's new limits act on the next request.
func TestLimits_Reload_AppliesNewLimits(t *testing.T) {
	l := newLimited(t, config.Limits{PerTokenPerMinute: 2, GlobalPerMinute: 120, AuthFailuresPerIPPerMinute: 10})
	wantOK(t, l.do(l.tok, "192.0.2.1:1"), "1")
	wantOK(t, l.do(l.tok, "192.0.2.1:1"), "2")
	want429(t, l.do(l.tok, "192.0.2.1:1"), "3 at 2 a minute")
	cfg := *l.s.config()
	cfg.Limits.PerTokenPerMinute = 60
	l.s.cfg.Store(&cfg)
	// The next request sees the new limit: still refused, as the bucket is empty, but from now
	// it refills at 60 a minute, one a second, and holds up to 60.
	if ra := want429(t, l.do(l.tok, "192.0.2.1:1"), "at once after the reload"); ra != 1 {
		t.Errorf("Retry-After %d after raising the limit to 60 a minute, want 1", ra)
	}
	l.fc.Advance(time.Second)
	wantOK(t, l.do(l.tok, "192.0.2.1:1"), "after raising the limit")
}

// TestLimits_SC003_FloodDoesNotStarveOthers: a guessed-token flood from one address, and a token
// far over its own limit, never stop a legitimate token on another address.
func TestLimits_SC003_FloodDoesNotStarveOthers(t *testing.T) {
	l := newLimited(t, defaultLimits)
	greedy := l.addToken(t, "greedy")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				l.do(junkToken, "203.0.113.66:1")
				l.do(greedy, "203.0.113.67:1")
			}
		}()
	}
	for i := 0; i < 30; i++ {
		if w := l.do(l.tok, "192.0.2.10:1"); w.Code != http.StatusOK {
			close(stop)
			wg.Wait()
			t.Fatalf("legitimate request %d during the flood: %d %s", i+1, w.Code, w.Body)
		}
	}
	close(stop)
	wg.Wait()
}

// logEvents decodes the JSON lines of log with the given event.
func logEvents(t *testing.T, log, event string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(log, "\n") {
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("log line is not JSON: %q", line)
		}
		if v["event"] == event {
			out = append(out, v)
		}
	}
	return out
}

// TestLimits_M2_InFlightFailuresCounted: requests that pass the address gate together, up to the
// request cap, are all counted when they fail: the bucket goes into debt and the gate stays shut
// until it is paid off, so at most the limit plus one cap's worth are checked (phase 5 review M2).
func TestLimits_M2_InFlightFailuresCounted(t *testing.T) {
	ls := newLimiters()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	lim := config.Limits{PerTokenPerMinute: 30, GlobalPerMinute: 120, AuthFailuresPerIPPerMinute: 10}
	const client = "198.51.100.7"
	for i := 0; i < 9; i++ {
		ls.authFailed(client, lim, now)
	}
	for i := 0; i < maxRequests; i++ { // one failure left: every request in flight passes the gate
		if _, blocked := ls.addressBlocked(client, lim, now); blocked {
			t.Fatalf("gate shut with a failure left (request %d)", i)
		}
	}
	for i := 0; i < maxRequests; i++ {
		ls.authFailed(client, lim, now)
	}
	// 1 - 32 = -31: one failure is back after 32 refills of 6 s.
	refill := 6 * time.Second
	if ra, blocked := ls.addressBlocked(client, lim, now.Add(31*refill)); !blocked || ra != 6 {
		t.Fatalf("after 31 refills: blocked %v, Retry-After %d; want blocked, 6", blocked, ra)
	}
	if _, blocked := ls.addressBlocked(client, lim, now.Add(32*refill)); blocked {
		t.Fatal("still blocked once the debt was paid")
	}
	// Over the first minute: the 9 + 32 checked, and nothing more until the debt is paid.
	checked := 9 + maxRequests
	for s := time.Duration(0); s < time.Minute; s += time.Second {
		if _, blocked := ls.addressBlocked(client, lim, now.Add(s)); !blocked {
			checked++
		}
	}
	if checked > lim.AuthFailuresPerIPPerMinute+maxRequests {
		t.Errorf("%d tokens checked in a minute, want at most %d", checked, lim.AuthFailuresPerIPPerMinute+maxRequests)
	}
}

// TestLimits_M3_RefusalsSummarised: a valid token retrying past its limit writes its first
// per_token_per_minute refusals as mint events, and the rest as one mint_rate_limited_summary
// per token per minute, in audit.jsonl and on stdout (FR-016, phase 5 review M3).
func TestLimits_M3_RefusalsSummarised(t *testing.T) {
	l := newLimited(t, config.Limits{PerTokenPerMinute: 2, GlobalPerMinute: 120, AuthFailuresPerIPPerMinute: 10})
	dir := l.s.opts.DataDir
	l.s.log.SetRecordDir(dir)
	for i := 0; i < 2; i++ {
		wantOK(t, l.do(l.tok, "192.0.2.1:1"), "within the limit")
	}
	const retries = 500
	for i := 0; i < retries; i++ {
		want429(t, l.do(l.tok, "192.0.2.1:1"), "retry")
	}
	l.s.writeLimitedSummaries(l.s.limited.Flush(l.fc.Now().Add(time.Minute)))
	var refused int
	for _, e := range logEvents(t, l.logs.String(), "mint") {
		if e["error"] == "rate_limited" {
			refused++
		}
	}
	sums := logEvents(t, l.logs.String(), "mint_rate_limited_summary")
	if refused != 2 || len(sums) != 1 || sums[0]["count"] != float64(retries-2) || sums[0]["token_name"] != "agent" ||
		sums[0]["minute"] != "2026-12-15T10:00:00Z" {
		t.Fatalf("%d refused mint lines and summaries %v; want 2 and one counting %d", refused, sums, retries-2)
	}
	if lines, _, _ := recordFiles(t, dir); lines != 2+2+1 {
		t.Errorf("%d lines in audit.jsonl, want 2 validated, 2 refused and 1 summary", lines)
	}
}

// TestLimits_M4_DebtCapped: a flood of failures (requests without a token are not gated, so
// they keep failing) leaves the bucket at most one request cap in debt: the address is let in
// again after maxRequests+1 refills, a few minutes at the defaults, not hours (phase 5 re-review M4).
func TestLimits_M4_DebtCapped(t *testing.T) {
	ls := newLimiters()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	lim := defaultLimits // 10 a minute: one refill every 6 s
	const client = "198.51.100.7"
	for i := 0; i < 1000; i++ {
		ls.authFailed(client, lim, now)
	}
	refill := 6 * time.Second
	ra, blocked := ls.addressBlocked(client, lim, now)
	if !blocked || ra > (maxRequests+1)*6 {
		t.Fatalf("after 1,000 failures: blocked %v, Retry-After %d s; want blocked, at most %d s", blocked, ra, (maxRequests+1)*6)
	}
	if _, blocked := ls.addressBlocked(client, lim, now.Add(time.Duration(maxRequests+1)*refill)); blocked {
		t.Fatalf("still blocked after %s", time.Duration(maxRequests+1)*refill)
	}
}
