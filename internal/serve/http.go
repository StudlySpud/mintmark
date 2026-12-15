package serve

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/netutil"

	"github.com/StudlySpud/mintmark/internal/audit"
	"github.com/StudlySpud/mintmark/internal/clock"
	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/tlskey"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// Server is a started minter.
type Server struct {
	state // the configuration and trust a reload may replace (state.go)
	log   *Logger
	key   *SigningKey
	opts  Options
	lock  *os.File // the data directory's lock, held while the minter runs

	tokens   *tokens.Cache
	usage    *usageRecorder
	storeMu  sync.Mutex
	storeErr string // the token store's last logged failure, "" when readable

	// clock drives the time-based parts milestone 5 adds (limits, summaries, warnings, the
	// reload loop). Always clock.Real in the binary; in-process tests may set a fake.
	clock clock.Clock

	rl reloadMemory // what the reload loop last saw; startup and the loop only (reload.go)

	attempts *audit.Summariser // refused attempts per address per minute (auth.go)
	limits   *limiters         // the three rate limits (limits.go)
	slots    chan struct{}     // the request cap: one entry per request in progress
	httpErr  *httpErrorLog     // net/http's error reports, throttled; set by httpServer

	limited      *audit.Summariser // a token's rate-limit refusals per minute, keyed by token id (mint.go)
	limitedNames sync.Map          // token id -> name, for those summaries

	pair atomic.Pointer[tlskey.Pair] // the serving TLS pair; nil without native TLS (tls.go)

	auditBytes    atomic.Int64 // audit.jsonl's size at the reload loop's last look (health.go)
	opKeysFailing atomic.Bool  // with no trust in force: the operator keys are the trouble
}

// newServer is a Server with its limits and request cap made; the caller fills in the rest.
func newServer(log *Logger) *Server {
	return &Server{log: log, clock: clock.Real{}, attempts: audit.NewSummariser(), limits: newLimiters(),
		slots: make(chan struct{}, maxRequests), limited: audit.NewSummariser()}
}

// The fixed HTTP limits of research R3, one budget: WriteTimeout runs from the end of the
// headers, so it covers the body read, the mint and writing the response, and a mint that
// completes is never cut off. Variables only so in-process tests can shorten them; the binary
// never changes them.
var (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 15 * time.Second // headers and body
	writeTimeout      = 50 * time.Second // readTimeout + mintTimeout + 10 s to write
	idleTimeout       = 60 * time.Second
	maxConnections    = 256 // open connections; past it Accept waits
	maxRequests       = 32  // requests in progress; past it 429 at once
)

const (
	maxHeaderBytes = 8 << 10
	shutdownGrace  = 10 * time.Second
	httpErrorEvery = 10 * time.Second // at most one http_error line this often
	capRetryAfter  = 1                // Retry-After, in seconds, when the request cap is full
)

// httpErrorLog takes net/http's own error lines (a failed TLS or header read, a panic a handler
// did not recover) and logs one JSON event with fixed text instead: their text can quote
// whatever a client sent, or a panic's value (N2, N17, phase 6 review L3). At most one line is
// written per httpErrorEvery; the next one says how many were suppressed in between, so a
// scanner cannot flood the log (FR-006).
type httpErrorLog struct {
	log *Logger
	now func() time.Time

	mu         sync.Mutex
	last       time.Time
	suppressed int
}

// flush writes a line for reports suppressed since the last line, once httpErrorEvery has passed
// since it, or at once when final (shutdown), so a burst followed by silence is still counted
// (phase 5 review L1). Called by the minter's one-second ticker.
func (h *httpErrorLog) flush(final bool) {
	h.mu.Lock()
	now := h.now()
	if h.suppressed == 0 || (!final && now.Sub(h.last) < httpErrorEvery) {
		h.mu.Unlock()
		return
	}
	h.last = now
	n := h.suppressed
	h.suppressed = 0
	h.mu.Unlock()
	h.log.Warn("http_error", F("message", "the HTTP server reported errors on connections; their text is not logged"),
		F("suppressed", n))
}

func (h *httpErrorLog) Write(p []byte) (int, error) {
	h.mu.Lock()
	now := h.now()
	if !h.last.IsZero() && now.Sub(h.last) < httpErrorEvery {
		h.suppressed++
		h.mu.Unlock()
		return len(p), nil
	}
	h.last = now
	n := h.suppressed
	h.suppressed = 0
	h.mu.Unlock()
	h.log.Warn("http_error", F("message", "the HTTP server reported an error on a connection; its text is not logged"),
		F("suppressed", n))
	return len(p), nil
}

// Ready reports whether the minter loaded its trust.
func (s *Server) Ready() bool { return s.ready() }

// httpServer is the minter's http.Server: the fixed limits, and net/http's own errors logged
// as one fixed JSON event (N2, N17).
func (s *Server) httpServer() *http.Server {
	s.httpErr = &httpErrorLog{log: s.log, now: time.Now}
	return &http.Server{
		Handler:           s,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          log.New(s.httpErr, "", 0),
		// OPTIONS * reaches ServeHTTP, so it gets the usual bodiless 404 with no-store rather
		// than net/http's own 200 (phase 7 review L1).
		DisableGeneralOptionsHandler: true,
	}
}

// serve answers HTTP on l until ctx ends, then lets in-flight requests finish.
func (s *Server) serve(ctx context.Context, l net.Listener, hup <-chan os.Signal) int {
	srv := s.httpServer()
	// The connection cap: past it Accept waits, so no goroutine is spent on an extra connection,
	// and Go's own fixed-text answers are bounded too (research R3, issue #25).
	l = netutil.LimitListener(l, maxConnections)
	if s.pair.Load() != nil {
		// TLS only: plain HTTP fails the handshake and reaches no handler (FR-001, US1 AC6).
		l = tls.NewListener(l, s.tlsConfig())
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(l) }()
	uctx, stopUsage := context.WithCancel(ctx)
	defer stopUsage()
	go s.usage.run(uctx, usageFlushEvery)
	summariesDone := make(chan struct{})
	go func() { defer close(summariesDone); s.runSummaries(uctx) }()
	defer func() { stopUsage(); <-summariesDone }()
	// The reload loop stops before shutdown clears the trust, so the two never race.
	rctx, stopReload := context.WithCancel(ctx)
	reloadDone := make(chan struct{})
	go func() { defer close(reloadDone); s.reloadLoop(rctx, hup) }()
	defer func() { stopReload(); <-reloadDone }()
	select {
	case err := <-errc:
		s.usage.flush()
		s.log.Log(config.LevelError, "shutdown", F("reason", fmt.Sprintf("the server stopped: %v", err)))
		return ExitFatal
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	err := srv.Shutdown(sctx)
	s.usage.flush()
	stopReload()
	<-reloadDone
	s.swapTrust(nil) // closes it once the last request is done; Shutdown has waited for them
	defer s.lock.Close()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.log.Warn("shutdown", F("reason", "in-flight requests did not finish within 10 s"))
		return ExitOK
	}
	s.log.Info("shutdown", F("reason", "stopped by signal"))
	return ExitOK
}

// tokenRoutes are the routes that take a token: refusals on them before a valid token are
// recorded as attempts; the open routes record none (FR-005, phase 5 review L2).
var tokenRoutes = map[string]bool{"/v1/mint": true, "/v1/hosts": true, "/v1/types": true}

// routes maps each routed path to its one method.
var routes = map[string]string{
	"/healthz":         http.MethodGet,
	"/readyz":          http.MethodGet,
	"/v1/mint":         http.MethodPost,
	"/v1/hosts":        http.MethodGet,
	"/v1/types":        http.MethodGet,
	"/v1/signing-key":  http.MethodGet,
	"/v1/openapi.json": http.MethodGet,
}

// ServeHTTP routes exactly the milestone's endpoints (contract mint-api.md): anything else is
// 404, a routed path with another method 405 with Allow, both with an empty body. Every response
// says Cache-Control: no-store, and none names the server (N9). Then the order of research R11:
// a request slot (429 at once when the cap is full), the open endpoints, and for token routes
// the client address (400 for a trusted proxy's malformed headers) and the rest in mint.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	method, ok := routes[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// The health endpoints take no request slot: a monitor sees readiness while mints fill the
	// cap (research R3). The connection cap and timeouts still bound them.
	switch r.URL.Path {
	case "/healthz":
		s.healthz(w)
		return
	case "/readyz":
		s.readyz(w)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		rid := requestID()
		if tokenRoutes[r.URL.Path] { // an attempt is a request on a token route (contract audit-log.md)
			c, _ := clientOf(r, s.config().TrustedProxies) // on a bad header, the peer is recorded
			s.attempt(r, c, rid, "rate_limited", "", "the request cap is full")
		}
		tooMany(w, capRetryAfter, rid)
		return
	}
	switch r.URL.Path {
	case "/v1/signing-key":
		s.signingKey(w)
	case "/v1/openapi.json":
		s.openapi(w)
	case "/v1/mint":
		s.mint(w, r)
	case "/v1/hosts":
		s.discover(w, r, hostsFor)
	case "/v1/types":
		s.discover(w, r, typesBody)
	}
}

// tooMany writes the one 429 of the limits, with Retry-After in whole seconds.
func tooMany(w http.ResponseWriter, retry int, rid string) {
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests; retry later", rid)
}

// signingKey answers GET /v1/signing-key: the minter's name and public key, even when not ready.
func (s *Server) signingKey(w http.ResponseWriter) {
	name := s.config().Name // read once, at the start (state.go)
	writeJSON(w, http.StatusOK, struct {
		Name           string `json:"name"`
		PublicKey      string `json:"public_key"`
		Fingerprint    string `json:"fingerprint"`
		AllowedSigners string `json:"allowed_signers"`
	}{name, s.key.Line(), s.key.Fingerprint(), s.key.AllowedSigners(name)})
}

// bearer returns the token of exactly one "Authorization: Bearer <token>" header in the token's
// grammar (contract mint-api.md, step 1), or false.
func bearer(r *http.Request) (string, bool) {
	hs := r.Header.Values("Authorization")
	if len(hs) != 1 || len(hs[0]) < 7 || hs[0][:7] != "Bearer " {
		return "", false
	}
	tok := hs[0][7:]
	return tok, tokens.Grammar.MatchString(tok)
}

// writeError writes a section 5.4 error.
func writeError(w http.ResponseWriter, status int, code, detail, id string) {
	writeJSON(w, status, struct {
		Error     string `json:"error"`
		Detail    string `json:"detail"`
		RequestID string `json:"request_id"`
	}{code, detail, id})
}

// writeJSON writes v as the response body, ending with one newline.
func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"error":"internal","detail":"internal error"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// requestID is a random UUID version 4.
func requestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
