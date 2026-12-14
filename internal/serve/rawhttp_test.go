package serve_test

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// raw sends req on a new connection to the minter and returns everything it answers.
func raw(t *testing.T, m *testkit.Minter, req string) string {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(m.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	if c, ok := conn.(*net.TCPConn); ok {
		c.CloseWrite()
	}
	out, _ := io.ReadAll(conn)
	return string(out)
}

// TestServe_5_1_InvalidHTTP: phase 7 review L1. Requests that are not valid HTTP are answered by
// Go's HTTP server with fixed text (contract mint-api.md's one exception), never repeating
// anything from the request; OPTIONS * reaches the minter and gets the bodiless 404 with
// no-store.
func TestServe_5_1_InvalidHTTP(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	_, canary, _, _ := tokens.New()
	testkit.RegisterValue(t, canary)
	host := "Host: x\r\n"
	for _, c := range []struct{ name, req, status string }{
		{"malformed header line", "POST /v1/mint HTTP/1.1\r\n" + host + "Authorization " + canary + "\r\n\r\n", "400"},
		{"duplicate Content-Length", "POST /v1/mint HTTP/1.1\r\n" + host + "Authorization: Bearer " + canary + "\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}", "400"},
		{"headers over the limit", "GET /v1/signing-key HTTP/1.1\r\n" + host + "X-A: " + canary + strings.Repeat("a", 20000) + "\r\n\r\n", "431"},
		{"unknown HTTP version", "GET /v1/signing-key HTTP/9.9\r\n" + host + "X-A: " + canary + "\r\n\r\n", "505"},
		{"unknown Transfer-Encoding", "POST /v1/mint HTTP/1.1\r\n" + host + "Authorization: Bearer " + canary + "\r\nTransfer-Encoding: " + canary[:20] + "\r\n\r\n", "501"},
	} {
		out := raw(t, m, c.req)
		if !strings.HasPrefix(out, "HTTP/1.1 "+c.status+" ") {
			t.Errorf("%s: answer %q, want %s", c.name, firstLine(out), c.status)
		}
		if strings.Contains(out, canary) || strings.Contains(out, canary[:20]) {
			t.Errorf("%s: the answer repeats the request: %q", c.name, out)
		}
	}
	out := raw(t, m, "OPTIONS * HTTP/1.1\r\n"+host+"Connection: close\r\n\r\n")
	if !strings.HasPrefix(out, "HTTP/1.1 404 ") || !strings.Contains(out, "Cache-Control: no-store\r\n") ||
		!strings.HasSuffix(out, "\r\n\r\n") {
		t.Errorf("OPTIONS *: %q, want a bodiless 404 with no-store", out)
	}
	m.Stop()
	if strings.Contains(string(m.Output()), canary) {
		t.Error("the log repeats a malformed request's header")
	}
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\r\n")
	return l
}
