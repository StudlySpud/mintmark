package serve

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/StudlySpud/mintmark/internal/tokens"
)

// usageFlushEvery is how often last-used times are written to token-usage.json (F26: at most a
// minute stale). They are written at shutdown too.
const usageFlushEvery = time.Minute

// authenticate is step 1 of contract mint-api.md: exactly one bearer token in the grammar,
// stored, matching in constant time, neither expired nor revoked. Every failure is the one 401,
// whatever the cause; the cause goes to the log only. A token store that cannot be read makes
// the minter not ready (503) for as long as it stays unreadable. The token is never logged.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, rid string) (*tokens.Token, bool) {
	tok, ok := bearer(r)
	if !ok {
		s.unauthorized(w, rid, "", "no Authorization header of one bearer token in the token's form")
		return nil, false
	}
	id, _ := tokens.ParseToken(tok)
	store, err := s.tokens.Get()
	s.noteStore(err)
	if err != nil {
		s.log.Info("mint", F("request_id", rid), F("outcome", "refused"), F("error", "not_ready"),
			F("reason", "the token store cannot be read"))
		writeError(w, http.StatusServiceUnavailable, "not_ready", "the minter is not ready; see its log", rid)
		return nil, false
	}
	t := store.ByID(id)
	stored := ""
	if t != nil {
		stored = t.SHA256
	}
	matches := tokens.Matches(tok, stored) // one comparison, also for an unknown id (N4)
	now := time.Now()
	switch {
	case t == nil:
		s.unauthorized(w, rid, "", "unknown token id")
		return nil, false
	case !matches:
		s.unauthorized(w, rid, t.ID, "wrong secret for the token id")
		return nil, false
	case t.Status(now) != tokens.Active:
		s.unauthorized(w, rid, t.ID, "token "+t.Status(now))
		return nil, false
	}
	s.usage.seen(t.ID, now)
	return t, true
}

// unauthorized answers the one 401 of section 5.4 and logs why. tokenID is given only for a
// token that exists.
func (s *Server) unauthorized(w http.ResponseWriter, rid, tokenID, reason string) {
	fields := []Field{F("request_id", rid), F("outcome", "refused"), F("error", "unauthorized")}
	if tokenID != "" {
		fields = append(fields, F("token_id", tokenID))
	}
	s.log.Info("mint", append(fields, F("reason", reason))...)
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
			F("action", "see docs/operator-guide.md, \"Recovering an unreadable token store\": after restoring a backup, revoke again every token revoked since it was taken; the minter reads the store again on the next request"))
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
