package serve

import (
	"math"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/StudlySpud/mintmark/internal/audit"
	"github.com/StudlySpud/mintmark/internal/config"
)

// Bounds of the limiters' memory (research R2).
const (
	maxAddrLimiters = 10000            // client keys with a failure bucket; past it, none for new keys
	limiterSweep    = time.Minute      // how often full address buckets and idle tokens are dropped
	tokenIdle       = 10 * time.Minute // a token limiter unused this long is dropped
)

// limiters are the three rate limits of N5 (data-model.md Rate limit state): token buckets
// refilled at N a minute with a burst of N, read from the configuration in force on each call so
// a reload applies new limits at once. In memory only; a restart resets them.
type limiters struct {
	mu        sync.Mutex
	global    *rate.Limiter
	tokens    map[string]*tokenLimiter
	addrs     map[string]*rate.Limiter
	lastSweep time.Time
}

type tokenLimiter struct {
	lim  *rate.Limiter
	used time.Time
}

func newLimiters() *limiters {
	return &limiters{tokens: map[string]*tokenLimiter{}, addrs: map[string]*rate.Limiter{}}
}

// perMinute makes or adjusts a bucket for n a minute, burst n, as of now.
func perMinute(l *rate.Limiter, n int, now time.Time) *rate.Limiter {
	lim := rate.Limit(float64(n) / 60)
	if l == nil {
		return rate.NewLimiter(lim, n)
	}
	if l.Limit() != lim || l.Burst() != n {
		l.SetLimitAt(now, lim)
		l.SetBurstAt(now, n)
	}
	return l
}

// retryAfter is how long until l holds one token again, in whole seconds, at least 1.
func retryAfter(l *rate.Limiter, now time.Time) int {
	missing := 1 - l.TokensAt(now)
	if missing <= 0 || l.Limit() <= 0 {
		return 1
	}
	s := int(math.Ceil(missing / float64(l.Limit())))
	if s < 1 {
		s = 1
	}
	return s
}

// sweep drops address buckets that are full again (their address idle for a while) and token
// limiters unused for tokenIdle; a revoked token stops being used, so it goes too. At most once
// a minute; called with the lock held.
func (ls *limiters) sweep(now time.Time) {
	if now.Sub(ls.lastSweep) < limiterSweep {
		return
	}
	ls.lastSweep = now
	for k, l := range ls.addrs {
		if l.TokensAt(now) >= float64(l.Burst()) {
			delete(ls.addrs, k)
		}
	}
	for id, t := range ls.tokens {
		if now.Sub(t.used) >= tokenIdle {
			delete(ls.tokens, id)
		}
	}
}

// addrBucket is key's own failure bucket, made when create is set and there is room, or nil.
// While the map is full a new key gets none and is not limited per address: an address is
// blocked only by its own failures, never by a bucket others drained (phase 5 review M1).
func (ls *limiters) addrBucket(key string, n int, now time.Time, create bool) *rate.Limiter {
	if l, ok := ls.addrs[key]; ok {
		return perMinute(l, n, now)
	}
	if !create || len(ls.addrs) >= maxAddrLimiters {
		return nil
	}
	l := perMinute(nil, n, now)
	ls.addrs[key] = l
	return l
}

// addressBlocked reports whether the client's failure bucket is empty, and if so the
// Retry-After: the gate a request presenting a token passes before the token is checked (FR-005).
func (ls *limiters) addressBlocked(client string, lim config.Limits, now time.Time) (int, bool) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.sweep(now)
	l := ls.addrBucket(audit.ClientKey(client), lim.AuthFailuresPerIPPerMinute, now, false)
	if l == nil || l.TokensAt(now) >= 1 {
		return 0, false
	}
	return retryAfter(l, now), true
}

// authFailed counts one failure against the client's bucket. It reserves rather than allows, so
// a failure past an empty bucket puts it into debt: requests that passed the gate together, up to
// the request cap, are all counted, and the gate stays shut until the debt is paid (phase 5 review
// M2). The debt stops at one request cap's worth: requests without a token are not gated, so
// without a floor a flood of them from a shared address would lock its valid tokens out for as
// long as the flood lasted, plus hours (phase 5 re-review M4). At most maxRequests+2 refills: the
// last failure may be counted just above the floor (phase 5 final check L1).
func (ls *limiters) authFailed(client string, lim config.Limits, now time.Time) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.sweep(now)
	if l := ls.addrBucket(audit.ClientKey(client), lim.AuthFailuresPerIPPerMinute, now, true); l != nil &&
		l.TokensAt(now) > -float64(maxRequests) {
		l.ReserveN(now, 1)
	}
}

// tokenAllowed takes one request from both the global and the token's bucket, or neither: a
// token over its own limit does not use up the global budget (research R11). When refused it
// returns the Retry-After of the bucket that is empty (the longer, when both are).
func (ls *limiters) tokenAllowed(tokenID string, lim config.Limits, now time.Time) (int, bool) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.sweep(now)
	ls.global = perMinute(ls.global, lim.GlobalPerMinute, now)
	t := ls.tokens[tokenID]
	if t == nil {
		t = &tokenLimiter{}
		ls.tokens[tokenID] = t
	}
	t.lim = perMinute(t.lim, lim.PerTokenPerMinute, now)
	t.used = now
	gOK, tOK := ls.global.TokensAt(now) >= 1, t.lim.TokensAt(now) >= 1
	if gOK && tOK {
		ls.global.AllowN(now, 1)
		t.lim.AllowN(now, 1)
		return 0, true
	}
	wait := 0
	if !gOK {
		wait = retryAfter(ls.global, now)
	}
	if !tOK {
		wait = max(wait, retryAfter(t.lim, now))
	}
	return wait, false
}

// sizes reports how many address and token limiters are held, for tests of the bounds.
func (ls *limiters) sizes() (addrs, tokens int) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return len(ls.addrs), len(ls.tokens)
}
