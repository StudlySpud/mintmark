package serve

import (
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/clock"
	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tlskey"
)

// TestTLS_US1_AC5_ExpiryWarning: a serving certificate within 14 days of its expiry is warned
// about at start, on a new pair and once a day (not on every check), and /readyz shows the
// warning while still answering 200. One 20 days out is not, until time brings it within 14.
func TestTLS_US1_AC5_ExpiryWarning(t *testing.T) {
	ip := newInProcess(t)
	s := ip.s
	start := time.Now()
	fake := clock.NewFake(start)
	s.clock = fake
	warnings := func() int { return strings.Count(ip.logs.String(), `"event":"tls_certificate_expiring"`) }
	ca := testkit.NewTestCA(t)
	load := func(o testkit.TLSOptions) *tlskey.Pair {
		t.Helper()
		p := ca.Issue(t, t.TempDir(), o)
		pair, err := tlskey.Load(p.CertFile, p.KeyFile, start)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}

	// 20 days out: no warning at start, none on /readyz, until six and a bit days pass.
	s.pair.Store(load(testkit.TLSOptions{NotAfter: start.Add(20 * 24 * time.Hour)}))
	s.warnTLSExpiry(true)
	if b := readyz(t, s); warnings() != 0 || len(b.Warnings) != 0 || b.TLS == nil {
		t.Fatalf("20 days out: %d warnings, /readyz %v", warnings(), b.Warnings)
	}
	fake.Advance(6*24*time.Hour + time.Hour)
	s.reloadPass()
	b := readyz(t, s)
	if warnings() != 1 || len(b.Warnings) != 1 || b.Warnings[0] != warnTLSExpiring || !b.Ready {
		t.Fatalf("within 14 days: %d warnings, /readyz %v ready %v", warnings(), b.Warnings, b.Ready)
	}
	// Each check does not warn again; a day later one does.
	for i := 0; i < 5; i++ {
		fake.Advance(4 * time.Hour)
		s.reloadPass()
	}
	if warnings() != 1 {
		t.Fatalf("20 hours of checks: %d warnings, want 1", warnings())
	}
	fake.Advance(4 * time.Hour)
	s.reloadPass()
	if warnings() != 2 {
		t.Fatalf("a day later: %d warnings, want 2", warnings())
	}

	// Already within 14 days at start: warned at once.
	s.rl.tlsWarned = time.Time{}
	s.pair.Store(load(testkit.TLSOptions{NotAfter: fake.Now().Add(3 * 24 * time.Hour)}))
	s.warnTLSExpiry(true)
	if warnings() != 3 {
		t.Fatalf("at start: %d warnings, want 3", warnings())
	}
	if !strings.Contains(ip.logs.String(), `"action":"renew the certificate`) {
		t.Error("the warning says nothing about what to do")
	}
	// Without TLS there is nothing to warn about, and /readyz's tls is null.
	s.pair.Store(nil)
	fake.Advance(48 * time.Hour)
	s.reloadPass()
	if b := readyz(t, s); warnings() != 3 || len(b.Warnings) != 0 || b.TLS != nil {
		t.Fatalf("without TLS: %d warnings, /readyz %v tls %v", warnings(), b.Warnings, b.TLS)
	}
}
