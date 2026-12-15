package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/config"
)

var testProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("2001:db8:aa::/48")}

// TestClientAddr_FR025: the client address of research R7, from each kind of peer and header.
func TestClientAddr_FR025(t *testing.T) {
	for _, c := range []struct {
		name, remote string
		xff          []string
		proto        []string
		want, scheme string
		err          error
	}{
		{name: "untrusted peer ignores headers", remote: "192.0.2.1:5", xff: []string{"203.0.113.1"}, proto: []string{"nonsense"}, want: "192.0.2.1"},
		{name: "untrusted peer, malformed header ignored", remote: "192.0.2.1:5", xff: []string{"not an address"}, want: "192.0.2.1"},
		{name: "trusted peer, no header", remote: "10.0.0.5:5", want: "10.0.0.5"},
		{name: "trusted peer, one client", remote: "10.0.0.5:5", xff: []string{"203.0.113.1"}, want: "203.0.113.1"},
		{name: "rightmost untrusted wins over a spoofed left", remote: "10.0.0.5:5", xff: []string{"198.51.100.1, 203.0.113.1, 10.0.0.9"}, want: "203.0.113.1"},
		{name: "all trusted: leftmost", remote: "10.0.0.5:5", xff: []string{"10.0.0.7, 10.0.0.9"}, want: "10.0.0.7"},
		{name: "several headers joined in order", remote: "10.0.0.5:5", xff: []string{"198.51.100.1", "203.0.113.1,10.0.0.9"}, want: "203.0.113.1"},
		{name: "tabs and spaces trimmed", remote: "10.0.0.5:5", xff: []string{" \t203.0.113.1\t "}, want: "203.0.113.1"},
		{name: "IPv6 client", remote: "10.0.0.5:5", xff: []string{"2001:db8:1::9"}, want: "2001:db8:1::9"},
		{name: "IPv4-mapped client unmapped", remote: "10.0.0.5:5", xff: []string{"::ffff:203.0.113.4"}, want: "203.0.113.4"},
		{name: "IPv6 trusted peer", remote: "[2001:db8:aa:1::2]:5", xff: []string{"203.0.113.1"}, want: "203.0.113.1"},
		{name: "IPv4-mapped trusted peer", remote: "[::ffff:10.0.0.5]:5", xff: []string{"203.0.113.1"}, want: "203.0.113.1"},
		{name: "proto https", remote: "10.0.0.5:5", proto: []string{"https"}, want: "10.0.0.5", scheme: "https"},
		{name: "proto rightmost", remote: "10.0.0.5:5", proto: []string{"https, http"}, want: "10.0.0.5", scheme: "http"},
		{name: "port", remote: "10.0.0.5:5", xff: []string{"203.0.113.1:443"}, err: errForwardedFor},
		{name: "brackets", remote: "10.0.0.5:5", xff: []string{"[2001:db8::1]"}, err: errForwardedFor},
		{name: "zone", remote: "10.0.0.5:5", xff: []string{"fe80::1%eth0"}, err: errForwardedFor},
		{name: "unknown", remote: "10.0.0.5:5", xff: []string{"unknown"}, err: errForwardedFor},
		{name: "empty element", remote: "10.0.0.5:5", xff: []string{"203.0.113.1,,10.0.0.9"}, err: errForwardedFor},
		{name: "empty header", remote: "10.0.0.5:5", xff: []string{""}, err: errForwardedFor},
		{name: "hostname", remote: "10.0.0.5:5", xff: []string{"client.example.com"}, err: errForwardedFor},
		{name: "CIDR", remote: "10.0.0.5:5", xff: []string{"203.0.113.0/24"}, err: errForwardedFor},
		{name: "proto other", remote: "10.0.0.5:5", proto: []string{"ftp"}, err: errForwardedProto},
		{name: "proto upper case", remote: "10.0.0.5:5", proto: []string{"HTTPS"}, err: errForwardedProto},
		{name: "proto empty", remote: "10.0.0.5:5", proto: []string{""}, err: errForwardedProto},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = c.remote
			for _, v := range c.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			for _, v := range c.proto {
				r.Header.Add("X-Forwarded-Proto", v)
			}
			got, err := clientOf(r, testProxies)
			if err != c.err {
				t.Fatalf("error %v, want %v", err, c.err)
			}
			if c.err != nil {
				if got.String() != peerAddr(r).String() {
					t.Fatalf("on error the client is %s, want the peer", got)
				}
				return
			}
			if got.String() != c.want || got.scheme != c.scheme {
				t.Fatalf("client %s scheme %q, want %s %q", got, got.scheme, c.want, c.scheme)
			}
		})
	}
}

// TestClientAddr_FR025_RefusedRecorded: a trusted proxy's malformed header is a 400
// invalid_request with the fixed detail, recorded as an attempt, never a mint.
func TestClientAddr_FR025_RefusedRecorded(t *testing.T) {
	l := newLimited(t, config.Limits{PerTokenPerMinute: 30, GlobalPerMinute: 120, AuthFailuresPerIPPerMinute: 10}, "10.0.0.0/24")
	for _, c := range []struct{ hdr, value, detail string }{
		{"X-Forwarded-For", "unknown", "X-Forwarded-For is not a list of IP addresses"},
		{"X-Forwarded-Proto", "gopher", "X-Forwarded-Proto is not http or https"},
	} {
		w := l.do(l.tok, "10.0.0.5:1", c.hdr, c.value)
		var body map[string]string
		if w.Code != http.StatusBadRequest || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] != "invalid_request" || body["detail"] != c.detail {
			t.Fatalf("%s: %d %s", c.hdr, w.Code, w.Body)
		}
	}
	if n := len(logEvents(t, l.logs.String(), "mint")); n != 0 {
		t.Errorf("%d mint lines for refused headers", n)
	}
	var refused int
	for _, e := range logEvents(t, l.logs.String(), "attempt") {
		if e["error"] == "invalid_request" && e["client"] == "10.0.0.5" {
			refused++
		}
	}
	if refused != 2 {
		t.Errorf("%d invalid_request attempts, want 2:\n%s", refused, l.logs.String())
	}
	// A proxy's scheme is logged on the mint line.
	wantOK(t, l.do(l.tok, "10.0.0.5:1", "X-Forwarded-Proto", "https", "X-Forwarded-For", "203.0.113.1"), "with scheme")
	if ms := logEvents(t, l.logs.String(), "mint"); len(ms) != 1 || ms[0]["scheme"] != "https" || ms[0]["client"] != "203.0.113.1" {
		t.Errorf("mint line: %v", ms)
	}
}

// FuzzClientAddr: any header from a trusted peer gives either an error or a client that is a
// valid, unmapped, zoneless address appearing in the header (or the peer); never a panic.
func FuzzClientAddr(f *testing.F) {
	for _, s := range []string{"203.0.113.1", "a, b", "::ffff:1.2.3.4", "10.0.0.1, 10.0.0.2", "", ",", "fe80::1%x", "[::1]:80"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, xff string) {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0.0.5:1"
		r.Header.Set("X-Forwarded-For", xff)
		c, err := clientOf(r, testProxies)
		if err != nil {
			return
		}
		if !c.addr.IsValid() || c.addr.Zone() != "" || c.addr.Is4In6() {
			t.Fatalf("client %v from %q", c.addr, xff)
		}
		found := false
		for _, e := range strings.Split(xff, ",") {
			if a, err := netip.ParseAddr(strings.Trim(e, " \t")); err == nil && a.Unmap() == c.addr {
				found = true
			}
		}
		if !found {
			t.Fatalf("client %v is not in %q", c.addr, xff)
		}
	})
}
