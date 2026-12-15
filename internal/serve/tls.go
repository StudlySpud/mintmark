package serve

import (
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/tlskey"
)

// Native TLS (N22, FR-001 to FR-004, research R1). internal/tlskey loads the pair; this file
// serves it through GetCertificate on an atomic pointer, so a reload changes the certificate for
// new handshakes only and connections in progress keep the one they started with.

const (
	// tlsExpiringWithin: a serving certificate closer than this to its expiry is warned about.
	tlsExpiringWithin = 14 * 24 * time.Hour
	// tlsWarnEvery: while it is, the warning is logged at least this often.
	tlsWarnEvery = 24 * time.Hour
	// warnTLSExpiring is /readyz's warning code for it.
	warnTLSExpiring = "tls_certificate_expiring"
)

// loadTLS is startup step 5a: with tls set, load the pair or stop (contract
// mintmark-config-changes.md). Without tls it returns nil.
func loadTLS(cfg *config.Config, now time.Time) (*tlskey.Pair, error) {
	if cfg.TLS == nil {
		return nil, nil
	}
	p, err := tlskey.Load(cfg.TLS.CertFile, cfg.TLS.KeyFile, now)
	for i := 0; i < 3 && errors.Is(err, tlskey.ErrChanged); i++ {
		time.Sleep(100 * time.Millisecond) // a renewal landing now: look again once it has
		p, err = tlskey.Load(cfg.TLS.CertFile, cfg.TLS.KeyFile, now)
	}
	if errors.Is(err, tlskey.ErrChanged) {
		return nil, fatalf("tls: %v, and was still changing after 3 tries: start the minter again once the certificate renewal has finished", err)
	}
	if err != nil {
		return nil, fatalf("tls: %v", err)
	}
	return p, nil
}

// tlsConfig is the listener's TLS configuration: Go's defaults (TLS 1.2 and later, its cipher
// suites; FR-004), HTTP/1.1 only, as the plain listener, so one set of limits covers both, and
// the certificate read from the pointer at each handshake.
func (s *Server) tlsConfig() *tls.Config {
	return &tls.Config{
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.pair.Load().Certificate(), nil
		},
	}
}

// tlsFields are the serving certificate's public details for a log line.
func tlsFields(p *tlskey.Pair) []Field {
	return []Field{F("subject", p.Summary.Subject), F("sha256", p.Summary.SHA256),
		F("not_after", p.Summary.NotAfter.Format(time.RFC3339))}
}

// tlsExpiring reports whether the serving certificate, if any, expires within 14 days of now.
func (s *Server) tlsExpiring(now time.Time) bool {
	p := s.pair.Load()
	return p != nil && p.Summary.NotAfter.Sub(now) < tlsExpiringWithin
}

// warnTLSExpiry logs tls_certificate_expiring when the serving certificate expires within 14 days
// and either always is set (start, a new pair) or a day has passed since the last warning.
func (s *Server) warnTLSExpiry(always bool) {
	now := s.clock.Now()
	if !s.tlsExpiring(now) || (!always && now.Sub(s.rl.tlsWarned) < tlsWarnEvery) {
		return
	}
	s.rl.tlsWarned = now
	p := s.pair.Load()
	s.log.Warn(warnTLSExpiring, F("sha256", p.Summary.SHA256), F("not_after", p.Summary.NotAfter.Format(time.RFC3339)),
		F("action", "renew the certificate; the minter picks up the new files without a restart"))
}

// reloadTLS is the reload pass's TLS step (research R4, FR-003): when the configured files'
// stamps differ from the serving pair's, load them; a pair that loads replaces the serving one
// for new connections, one that does not is refused, keeping the serving pair, and logged once
// for those files as they are.
func (s *Server) reloadTLS() {
	cur, t := s.pair.Load(), s.config().TLS
	if cur == nil || t == nil {
		return
	}
	stamp, err := tlskey.StampOf(t.CertFile, t.KeyFile)
	if err == nil && stamp == cur.Stamp && t.CertFile == cur.CertFile && t.KeyFile == cur.KeyFile {
		s.rl.tlsFailed = ""
		return
	}
	seen := fmt.Sprintf("%s %s %v %v", t.CertFile, t.KeyFile, stamp, err)
	if seen == s.rl.tlsFailed {
		return // refused and logged already; quiet until the files change again
	}
	p, err := tlskey.Load(t.CertFile, t.KeyFile, s.clock.Now())
	if errors.Is(err, tlskey.ErrChanged) {
		return // a renewal landed mid-load: not a refusal, the next check loads it
	}
	if err != nil {
		s.rl.tlsFailed = seen
		s.log.Audit(config.LevelWarn, "tls_reload_refused", F("reason", err.Error()), F("serving_sha256", cur.Summary.SHA256),
			F("action", "the certificate in use is kept; fix the files and the next check loads them"))
		return
	}
	s.rl.tlsFailed = ""
	s.pair.Store(p)
	s.log.Audit(config.LevelInfo, "tls_reloaded", tlsFields(p)...)
	s.warnTLSExpiry(true)
}
