package serve

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/mint"
)

// setVar sets *p to v for the test, restoring it after.
func setVar[T any](t *testing.T, p *T, v T) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// served runs the in-process minter's own HTTP server (serve) on a loopback port until the test
// ends, with generous rate limits so only the caps under test act.
func served(t *testing.T) (*inProcess, string) {
	t.Helper()
	return servedOn(t, "127.0.0.1:0")
}

// servedOn is served listening on listen.
func servedOn(t *testing.T, listen string) (*inProcess, string) {
	t.Helper()
	ip := newInProcess(t)
	cfg := *ip.s.config()
	cfg.Limits = config.Limits{PerTokenPerMinute: 10000, GlobalPerMinute: 10000, AuthFailuresPerIPPerMinute: 10000}
	ip.s.cfg.Store(&cfg)
	l, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	go func() { done <- ip.s.serve(ctx, l, make(chan os.Signal)) }()
	t.Cleanup(func() { cancel(); <-done })
	return ip, l.Addr().String()
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func send(t *testing.T, c net.Conn, s string) {
	t.Helper()
	if _, err := io.WriteString(c, s); err != nil {
		t.Fatal(err)
	}
}

// response reads one response from c within d, or returns an error.
func response(c net.Conn, d time.Duration) (*http.Response, error) {
	c.SetReadDeadline(time.Now().Add(d))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return nil, err
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, nil
}

// closedWithin reports how long the server took to close c, failing past limit.
func closedWithin(t *testing.T, c net.Conn, limit time.Duration, what string) time.Duration {
	t.Helper()
	start := time.Now()
	c.SetReadDeadline(start.Add(limit))
	_, err := io.Copy(io.Discard, c)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("%s: the connection was still open after %s", what, limit)
	}
	return time.Since(start)
}

func mintHead(tok string, length int) string {
	return fmt.Sprintf("POST /v1/mint HTTP/1.1\r\nHost: m\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", tok, length)
}

const getSigningKey = "GET /v1/signing-key HTTP/1.1\r\nHost: m\r\nConnection: close\r\n\r\n"

// TestCaps_US2_AC6_RequestCap: with every request slot held by a mint whose body is still
// arriving, the next request gets 429 rate_limited with Retry-After: 1 at once; a freed slot
// serves again. (/healthz and /readyz take no slot: phase 6 adds them and their test.)
func TestCaps_US2_AC6_RequestCap(t *testing.T) {
	ip, addr := served(t)
	held := make([]net.Conn, maxRequests)
	for i := range held {
		held[i] = dial(t, addr)
		send(t, held[i], mintHead(ip.tok, 100)+"{")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(ip.s.slots) < maxRequests {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d slots held", len(ip.s.slots), maxRequests)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, req := range []string{getSigningKey, mintHead(ip.tok, len(dryRunReq)) + dryRunReq} {
		c := dial(t, addr)
		start := time.Now()
		send(t, c, req)
		resp, err := response(c, 2*time.Second)
		if err != nil || resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "1" ||
			resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("over the cap: %v %v", resp, err)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("the 429 took %s: it queued", d)
		}
	}
	held[0].Close()
	deadline = time.Now().Add(5 * time.Second)
	for len(ip.s.slots) >= maxRequests && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c := dial(t, addr)
	send(t, c, getSigningKey)
	if resp, err := response(c, 2*time.Second); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("after a slot was freed: %v %v", resp, err)
	}
	var capped int
	for _, e := range logEvents(t, ip.logs.String(), "attempt") {
		if e["error"] == "rate_limited" && e["reason"] == "the request cap is full" {
			capped++
		}
	}
	// The mint's refusal only: /v1/signing-key is open, and its refusal is no attempt (review L2).
	if capped != 1 {
		t.Errorf("%d cap refusals recorded as attempts, want 1 (the mint's)", capped)
	}
}

// TestCaps_US2_AC5_SlowClientsClosed: slow headers, a slow body and an idle connection are each
// closed at their fixed limit (shortened here; the binary's values are in TestCaps_R3_Budget).
func TestCaps_US2_AC5_SlowClientsClosed(t *testing.T) {
	setVar(t, &readHeaderTimeout, 300*time.Millisecond)
	setVar(t, &readTimeout, 600*time.Millisecond)
	setVar(t, &idleTimeout, 400*time.Millisecond)
	ip, addr := served(t)

	c := dial(t, addr)
	send(t, c, "GET /v1/signing-key HTTP/1.1\r\nHost: m\r\n")
	if d := closedWithin(t, c, 3*time.Second, "slow headers"); d < 250*time.Millisecond {
		t.Errorf("slow headers closed after %s, before the limit", d)
	}

	c = dial(t, addr)
	send(t, c, mintHead(ip.tok, 100)+"{")
	if d := closedWithin(t, c, 3*time.Second, "slow body"); d < 500*time.Millisecond {
		t.Errorf("slow body closed after %s, before the limit", d)
	}

	c = dial(t, addr)
	send(t, c, "GET /v1/signing-key HTTP/1.1\r\nHost: m\r\n\r\n")
	if resp, err := response(c, 2*time.Second); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("keep-alive request: %v %v", resp, err)
	}
	c.SetReadDeadline(time.Time{})
	if d := closedWithin(t, c, 3*time.Second, "idle connection"); d < 300*time.Millisecond {
		t.Errorf("idle connection closed after %s, before the limit", d)
	}
}

// TestCaps_R3_ConnectionCap: with every connection slot held, by malformed requests still
// arriving (Go answers those itself, issue #25), a new connection is not served until one closes.
func TestCaps_R3_ConnectionCap(t *testing.T) {
	setVar(t, &maxConnections, 4)
	_, addr := served(t)
	held := make([]net.Conn, maxConnections)
	for i := range held {
		held[i] = dial(t, addr)
		send(t, held[i], "GARBAGE /\x01")
		time.Sleep(50 * time.Millisecond) // accepted in order
	}
	c := dial(t, addr)
	send(t, c, getSigningKey)
	if resp, err := response(c, 500*time.Millisecond); err == nil {
		t.Fatalf("a connection past the cap was served: %d", resp.StatusCode)
	}
	held[0].Close()
	if resp, err := response(c, 3*time.Second); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("after a connection closed: %v %v", resp, err)
	}
}

// TestCaps_R3_Budget: the binary's timeouts are one budget: WriteTimeout, which runs from the end
// of the headers, covers the whole body read, the whole mint and 10 s to write the response.
func TestCaps_R3_Budget(t *testing.T) {
	if writeTimeout < readTimeout+mintTimeout+10*time.Second {
		t.Errorf("WriteTimeout %s < ReadTimeout %s + mint %s + 10 s: a mint that completes can be cut off",
			writeTimeout, readTimeout, mintTimeout)
	}
	if readHeaderTimeout != 5*time.Second || readTimeout != 15*time.Second || idleTimeout != 60*time.Second ||
		maxConnections != 256 || maxRequests != 32 {
		t.Errorf("fixed limits changed from research R3")
	}
}

// TestCaps_R3_MintResponseNotCutOff: a body that arrives slowly, then a slow mint, both within
// their limits, still get the 201 written (the budget of TestCaps_R3_Budget, scaled down).
func TestCaps_R3_MintResponseNotCutOff(t *testing.T) {
	setVar(t, &readTimeout, 800*time.Millisecond)
	setVar(t, &mintTimeout, 800*time.Millisecond)
	setVar(t, &writeTimeout, readTimeout+mintTimeout+400*time.Millisecond)
	setVar(t, &mintFiles, func(ctx context.Context, m mint.Minting, r *mint.Request) ([]mint.File, error) {
		time.Sleep(600 * time.Millisecond)
		return mint.Mint(ctx, m, r)
	})
	ip, addr := served(t)
	c := dial(t, addr)
	send(t, c, mintHead(ip.tok, len(realMintReq)))
	for i := 0; i < len(realMintReq); i += 20 {
		send(t, c, realMintReq[i:min(i+20, len(realMintReq))])
		time.Sleep(600 * time.Millisecond / time.Duration(len(realMintReq)/20+1))
	}
	resp, err := response(c, 5*time.Second)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("slow body and slow mint: %v %v\n%s", resp, err, ip.logs.String())
	}
}

// TestCaps_US2_AC7_GoAnswersBounded: net/http's own error reports are throttled to one
// http_error line per 10 s, the next carrying how many were suppressed.
func TestCaps_US2_AC7_GoAnswersBounded(t *testing.T) {
	var logs syncBuffer
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	h := &httpErrorLog{log: NewLogger(&logs, config.LevelInfo), now: func() time.Time { return now }}
	for i := 0; i < 50; i++ {
		h.Write([]byte("http: TLS handshake error"))
		now = now.Add(100 * time.Millisecond)
	}
	lines := logEvents(t, logs.String(), "http_error")
	if len(lines) != 1 || lines[0]["suppressed"] != float64(0) {
		t.Fatalf("lines: %v", lines)
	}
	now = now.Add(10 * time.Second)
	h.Write([]byte("x"))
	lines = logEvents(t, logs.String(), "http_error")
	if len(lines) != 2 || lines[1]["suppressed"] != float64(49) {
		t.Fatalf("lines: %v", lines)
	}
	if strings.Contains(logs.String(), "handshake") {
		t.Error("net/http's text reached the log")
	}
}

const realMintReq = `{"host":"app-host-01","service":"myapp","secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`

// TestCaps_L1_SuppressedCountFlushed: a burst of http_error reports followed by silence is still
// counted: the ticker's flush writes the suppressed count once 10 s have passed, and shutdown's
// flush writes whatever is left (phase 5 review L1).
func TestCaps_L1_SuppressedCountFlushed(t *testing.T) {
	var logs syncBuffer
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	h := &httpErrorLog{log: NewLogger(&logs, config.LevelInfo), now: func() time.Time { return now }}
	for i := 0; i < 50; i++ {
		h.Write([]byte("x"))
	}
	now = now.Add(5 * time.Second)
	h.flush(false)
	if n := len(logEvents(t, logs.String(), "http_error")); n != 1 {
		t.Fatalf("%d lines before 10 s passed, want 1", n)
	}
	now = now.Add(5 * time.Second)
	h.flush(false)
	lines := logEvents(t, logs.String(), "http_error")
	if len(lines) != 2 || lines[1]["suppressed"] != float64(49) {
		t.Fatalf("after silence: %v", lines)
	}
	h.flush(false)
	h.Write([]byte("x")) // within 10 s of the flushed line: suppressed
	h.flush(true)
	lines = logEvents(t, logs.String(), "http_error")
	if len(lines) != 3 || lines[2]["suppressed"] != float64(1) {
		t.Fatalf("at shutdown: %v", lines)
	}
}
