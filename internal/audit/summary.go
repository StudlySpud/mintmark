package audit

import (
	"net/netip"
	"sort"
	"sync"
	"time"
)

// MaxKeys bounds the addresses counted in one minute; past it, the rest share the key Other.
// With MaxSingles it bounds the attempts record of a flood from many addresses to about 1,600
// lines a minute (phase 4 re-review).
const MaxKeys = 1000

// Other is the key that counts every address past MaxKeys in a minute.
const Other = "other"

// MaxSingles bounds the attempts written singly in one minute, from all addresses together: a
// flood from many addresses, each under its own limit, is counted into the summaries past it
// (phase 4 review L2).
const MaxSingles = 600

// ClientKey is the address an attempt is counted under: the IPv4 address itself, or the /64
// of an IPv6 one, since one host holds a whole /64 (research R2).
func ClientKey(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, _ := a.WithZone("").Prefix(64)
	return p.String()
}

// Summary is one attempts_summary line: the attempts of one key in one minute past the ones
// written singly.
type Summary struct {
	Client string
	Minute time.Time
	Count  int
	Errors map[string]int
}

// Summariser decides which refused attempts are written one by one and counts the rest
// (data-model.md Attempt counter): per key per wall-clock minute, the first limit are single;
// later ones are counted and come out as one Summary when the minute ends.
type Summariser struct {
	mu      sync.Mutex
	minute  time.Time
	keys    map[string]*counter
	singles int // written singly this minute, all keys together
}

type counter struct {
	singles int
	count   int
	errors  map[string]int
}

// NewSummariser returns an empty summariser.
func NewSummariser() *Summariser { return &Summariser{keys: map[string]*counter{}} }

// Note records one attempt by key at now with the error code, and reports whether it is to be
// written singly. limit is the configuration's auth_failures_per_ip_per_minute, read per call
// since a reload may change it. Summaries of a minute that has ended are returned too, to be
// written before this attempt.
func (s *Summariser) Note(now time.Time, key, code string, limit int) (single bool, ended []Summary) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ended = s.roll(now)
	c := s.keys[key]
	if c == nil {
		if len(s.keys) >= MaxKeys {
			key = Other
			c = s.keys[Other]
		}
		if c == nil {
			c = &counter{errors: map[string]int{}}
			s.keys[key] = c
		}
	}
	if key != Other && c.singles < limit && s.singles < MaxSingles {
		c.singles++
		s.singles++
		return true, ended
	}
	c.count++
	c.errors[code]++
	return false, ended
}

// Flush returns the summaries of every minute that has ended by now: what the minter's
// one-second ticker writes, and what it writes at shutdown with a time past the minute.
func (s *Summariser) Flush(now time.Time) []Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.roll(now)
}

// roll ends the current minute if now is past it. Called with the lock held.
func (s *Summariser) roll(now time.Time) []Summary {
	m := now.UTC().Truncate(time.Minute)
	if !m.After(s.minute) {
		return nil
	}
	var out []Summary
	for k, c := range s.keys {
		if c.count > 0 {
			out = append(out, Summary{Client: k, Minute: s.minute, Count: c.count, Errors: c.errors})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Client < out[j].Client })
	s.minute = m
	s.keys = map[string]*counter{}
	s.singles = 0
	return out
}
