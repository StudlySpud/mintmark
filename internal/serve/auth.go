package serve

import (
	"context"
	"github.com/StudlySpud/mintmark/internal/runbook"
	"net/http"
	"sync"
	"time"

	"github.com/StudlySpud/mintmark/internal/audit"
	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// usageFlushEvery is how often last-used times are written to token-usage.json (F26: at most a
// minute stale). They are written at shutdown too.
const usageFlushEvery = time.Minute

// authenticate is step 1 of contract mint-api.md: exactly one bearer token in the grammar,
// stored, matching in constant time, neither expired nor revoked. Every failure is the one 401,
// whatever the cause; the cause goes to the log only. A token store that cannot be read makes
// the minter not ready (503) for as long as it stays unreadable. The token is never logged.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, c client, lim config.Limits, rid string) (*tokens.Token, bool) {
	fail := func(tokenID, reason string) {
		s.limits.authFailed(c.String(), lim, s.clock.Now()) // the address's failure bucket (FR-005)
		s.unauthorized(w, r, c, rid, tokenID, reason)
	}
	tok, ok := bearer(r)
	if !ok {
		fail("", "no Authorization header of one bearer token in the token's form")
		return nil, false
	}
	id, _ := tokens.ParseToken(tok)
	store, err := s.tokens.Get()
	s.noteStore(err)
	if err != nil {
		s.attempt(r, c, rid, "not_ready", "", "the token store cannot be read")
		writeError(w, http.StatusServiceUnavailable, "not_ready", "the minter is not ready; see its log", rid)
		return nil, false
	}
	t := store.ByID(id)
	stored := ""
	if t != nil {
		stored = t.SHA256
	}
	matches := tokens.Matches(tok, stored) // one comparison, also for an unknown id
	now := time.Now()
	switch {
	case t == nil:
		fail("", "unknown token id")
		return nil, false
	case !matches:
		fail(t.ID, "wrong secret for the token id")
		return nil, false
	case t.Status(now) != tokens.Active:
		fail(t.ID, "token "+t.Status(now))
		return nil, false
	}
	s.usage.seen(t.ID, now)
	return t, true
}

// unauthorized answers the one 401 of section 5.4 and records why as a refused attempt.
// tokenID is given only for a token that exists.
func (s *Server) unauthorized(w http.ResponseWriter, r *http.Request, c client, rid, tokenID, reason string) {
	s.attempt(r, c, rid, "unauthorized", tokenID, reason)
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid token", rid)
}

// noteStore logs when the token store becomes unreadable, or readable again, once per change.
func (s *Server) noteStore(err error) {
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	switch {
	case err != nil && err.Error() != s.storeErr:
		s.storeErr = err.Error()
		s.log.Warn("token_store_unreadable", F("reason", s.storeErr),
			F("action", "see "+runbook.Ref(runbook.RecoveringTokenStore)+": after restoring a backup, revoke again every token revoked since it was taken; the minter reads the store again on the next request"))
	case err == nil && s.storeErr != "":
		s.storeErr = ""
		s.log.Info("token_store_readable")
	}
}

// usageRecorder keeps each token's last use in memory and writes it to token-usage.json at most
// once a minute and at shutdown, so a request never waits on a disk write (research R3).
type usageRecorder struct {
	dir string
	log *Logger

	mu      sync.Mutex
	pending tokens.Usage
	failed  string // the last write failure logged
}

func newUsageRecorder(dir string, log *Logger) *usageRecorder {
	return &usageRecorder{dir: dir, log: log, pending: tokens.Usage{}}
}

func (u *usageRecorder) seen(id string, t time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if t.After(u.pending[id]) {
		u.pending[id] = t
	}
}

// run flushes every interval until ctx ends.
func (u *usageRecorder) run(ctx context.Context, every time.Duration) {
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			u.flush()
		}
	}
}

// flush writes the pending times. On failure they are kept for the next try, and the failure
// logged once until it changes.
func (u *usageRecorder) flush() {
	u.mu.Lock()
	pending := u.pending
	u.pending = tokens.Usage{}
	u.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	err := tokens.RecordUsage(u.dir, pending)
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil {
		for id, t := range pending {
			if t.After(u.pending[id]) {
				u.pending[id] = t
			}
		}
		if err.Error() != u.failed {
			u.failed = err.Error()
			u.log.Warn("token_usage_unwritable", F("reason", u.failed),
				F("action", "last-used times are kept in memory; fix or remove token-usage.json"))
		}
		return
	}
	u.failed = ""
}

// attempt records a request on a token route refused before a valid token was accepted
// (contract audit-log.md): singly up to the address's auth_failures_per_ip_per_minute in a
// minute, then counted into that minute's attempts_summary. Never in audit.jsonl (FR-016).
func (s *Server) attempt(r *http.Request, c client, rid, code, tokenID, reason string) {
	client := c.String()
	single, ended := s.attempts.Note(s.clock.Now(), audit.ClientKey(client), code, s.config().Limits.AuthFailuresPerIPPerMinute)
	s.writeSummaries(ended)
	if !single {
		return
	}
	path := r.URL.Path
	if _, ok := routes[path]; !ok {
		path = "other"
	}
	fields := []Field{F("request_id", rid), F("client", client), F("path", path), F("error", code)}
	if tokenID != "" {
		fields = append(fields, F("token_id", tokenID))
	}
	s.log.Attempt(config.LevelWarn, "attempt", append(fields, F("reason", reason))...)
}

// writeSummaries writes one attempts_summary per address for minutes that have ended.
func (s *Server) writeSummaries(sums []audit.Summary) {
	for _, m := range sums {
		s.log.Attempt(config.LevelWarn, "attempts_summary", F("client", m.Client), F("minute", m.Minute.Format(time.RFC3339)),
			F("count", m.Count), F("errors", m.Errors))
	}
}

// writeLimitedSummaries writes one mint_rate_limited_summary audit event per token for minutes
// that have ended (FR-016).
func (s *Server) writeLimitedSummaries(sums []audit.Summary) {
	for _, m := range sums {
		fields := []Field{F("token_id", m.Client)}
		if name, ok := s.limitedNames.Load(m.Client); ok {
			fields = append(fields, F("token_name", name))
		}
		s.log.Audit(config.LevelWarn, "mint_rate_limited_summary", append(fields, F("minute", m.Minute.Format(time.RFC3339)),
			F("count", m.Count))...)
	}
}

// runSummaries writes ended minutes' summaries every second until ctx ends, then the last
// minute's, so none is lost at shutdown.
func (s *Server) runSummaries(ctx context.Context) {
	t := s.clock.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.writeSummaries(s.attempts.Flush(s.clock.Now().Add(time.Minute)))
			s.writeLimitedSummaries(s.limited.Flush(s.clock.Now().Add(time.Minute)))
			if s.httpErr != nil {
				s.httpErr.flush(true)
			}
			return
		case <-t.C():
			s.writeSummaries(s.attempts.Flush(s.clock.Now()))
			s.writeLimitedSummaries(s.limited.Flush(s.clock.Now()))
			if s.httpErr != nil {
				s.httpErr.flush(false)
			}
		}
	}
}
