package serve

import (
	"sync"
	"sync/atomic"

	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/policy"
)

// trustRef is one loaded trust (the signed policy, .sops.yaml and their private copy) with a
// count of who holds it (data-model.md Loaded trust): the server while it is current, and each
// request that took it. States: current (the server holds it) → retired (replaced; only requests
// hold it) → closed (the last holder released it, and its private .sops.yaml copy is deleted).
// A request that took it keeps using it to the end, so no mint mixes two trusts and none loses
// its .sops.yaml copy mid-way (milestone 5 FR-011, phase 6 review note of milestone 4).
type trustRef struct {
	loaded *policy.Loaded
	refs   atomic.Int64 // holders; 0 once closed, and never raised again
	close  func() error // loaded.Close, replaceable in tests
	once   sync.Once
}

func newTrustRef(l *policy.Loaded) *trustRef {
	r := &trustRef{loaded: l, close: l.Close}
	r.refs.Store(1) // the server's own hold while it is current
	return r
}

// tryAcquire adds a holder unless the trust is already closed.
func (r *trustRef) tryAcquire() bool {
	for {
		n := r.refs.Load()
		if n <= 0 {
			return false
		}
		if r.refs.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// release drops one holder; the last one closes the trust.
func (r *trustRef) release() {
	if r.refs.Add(-1) == 0 {
		r.once.Do(func() { _ = r.close() })
	}
}

// state holds what a reload may replace while requests run: the configuration and the trust.
// Each request reads both once, at its start, and uses only what it read.
//
// The two are separate pointers, so a request may pair a trust with a configuration loaded a
// little before or after it. That is safe only because loading a trust reads no configuration
// field a reload can change: today it reads repository alone. Any configuration field the trust
// load reads MUST be one that config.FixedFieldsDiffer names (TestTrust_L4_ReadsOnlyFixedFields).
type state struct {
	cfg   atomic.Pointer[config.Config]
	trust atomic.Pointer[trustRef]
}

// config returns the configuration in force.
func (st *state) config() *config.Config { return st.cfg.Load() }

// acquireTrust returns the current trust with a hold on it, or nil when there is none (not
// ready). The caller releases it when its request ends.
func (st *state) acquireTrust() *trustRef {
	for {
		r := st.trust.Load()
		if r == nil {
			return nil
		}
		if r.tryAcquire() {
			return r
		}
		// Retired and closed between Load and tryAcquire: the pointer has moved on; read it again.
	}
}

// swapTrust makes r the current trust (nil: none) and gives up the server's hold on the one it
// replaces, which closes once its last request ends.
func (st *state) swapTrust(r *trustRef) {
	if old := st.trust.Swap(r); old != nil {
		old.release()
	}
}

// ready reports whether a trust is in force.
func (st *state) ready() bool { return st.trust.Load() != nil }
