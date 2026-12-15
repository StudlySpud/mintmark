package audit

import (
	"fmt"
	"testing"
	"time"
)

// TestAudit_FR016_SummaryAfterLimit: per key per minute, the first limit attempts are single;
// later ones are counted per error code and come out as one summary when the minute ends.
// IPv6 is keyed by its /64, and past MaxKeys addresses the rest count as other (N18).
func TestAudit_FR016_SummaryAfterLimit(t *testing.T) {
	s := NewSummariser()
	t0 := time.Date(2026, 12, 14, 19, 31, 5, 0, time.UTC)
	singles := 0
	for i := 0; i < 50; i++ {
		code := "unauthorized"
		if i%10 == 9 {
			code = "rate_limited"
		}
		single, ended := s.Note(t0.Add(time.Duration(i)*time.Second/2), "203.0.113.9", code, 10)
		if len(ended) != 0 {
			t.Fatal("a summary inside the minute")
		}
		if single {
			singles++
		}
	}
	if singles != 10 {
		t.Fatalf("%d single attempts, want the limit, 10", singles)
	}
	if got := s.Flush(t0.Add(40 * time.Second)); len(got) != 0 {
		t.Fatalf("flushed before the minute ended: %v", got)
	}
	got := s.Flush(t0.Add(time.Minute))
	if len(got) != 1 || got[0].Client != "203.0.113.9" || got[0].Count != 40 || !got[0].Minute.Equal(t0.Truncate(time.Minute)) ||
		got[0].Errors["unauthorized"]+got[0].Errors["rate_limited"] != 40 || got[0].Errors["rate_limited"] == 0 {
		t.Fatalf("summary: %+v", got)
	}
	// A new minute starts again with single attempts.
	if single, _ := s.Note(t0.Add(70*time.Second), "203.0.113.9", "unauthorized", 10); !single {
		t.Fatal("the next minute did not start with single attempts")
	}
	// The ended minute's summary also comes out of Note when no tick came between.
	s2 := NewSummariser()
	for i := 0; i < 3; i++ {
		s2.Note(t0, "198.51.100.1", "unauthorized", 1)
	}
	if _, ended := s2.Note(t0.Add(time.Minute), "198.51.100.1", "unauthorized", 1); len(ended) != 1 || ended[0].Count != 2 {
		t.Fatalf("ended: %+v", ended)
	}
}

func TestAudit_FR016_IPv6PerSlash64(t *testing.T) {
	if a, b := ClientKey("2001:db8:1:2::1"), ClientKey("2001:db8:1:2:ffff::9"); a != b || a != "2001:db8:1:2::/64" {
		t.Fatalf("keys %q %q", a, b)
	}
	if ClientKey("2001:db8:1:3::1") == ClientKey("2001:db8:1:2::1") {
		t.Fatal("two /64s share a key")
	}
	if k := ClientKey("::ffff:203.0.113.9"); k != "203.0.113.9" {
		t.Fatalf("mapped IPv4 keyed %q", k)
	}
	s := NewSummariser()
	t0 := time.Date(2026, 12, 14, 19, 31, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		s.Note(t0, ClientKey(fmt.Sprintf("2001:db8:1:2::%x", i+1)), "unauthorized", 2)
	}
	if got := s.Flush(t0.Add(time.Minute)); len(got) != 1 || got[0].Count != 3 {
		t.Fatalf("one /64's summary: %+v", got)
	}
}

func TestAudit_FR016_OtherPastMaxKeys(t *testing.T) {
	s := NewSummariser()
	t0 := time.Date(2026, 12, 14, 19, 31, 0, 0, time.UTC)
	for i := 0; i < MaxKeys; i++ {
		s.Note(t0, fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "unauthorized", 10)
	}
	for i := 0; i < 25; i++ {
		if single, _ := s.Note(t0, fmt.Sprintf("192.0.2.%d", i), "unauthorized", 10); single {
			t.Fatal("an address past the cap was written singly")
		}
	}
	// Past MaxSingles the first addresses are summarised too; the 25 past MaxKeys are "other".
	var other *Summary
	got := s.Flush(t0.Add(time.Minute))
	for i := range got {
		if got[i].Client == Other {
			other = &got[i]
		}
	}
	if other == nil || other.Count != 25 || len(got) != MaxKeys-MaxSingles+1 {
		t.Fatalf("%d summaries, other %+v", len(got), other)
	}
}

// TestAudit_L2_SinglesCappedAcrossAddresses: a flood from many addresses, each under its own
// limit, writes at most MaxSingles single lines a minute; the rest are counted per address
// (phase 4 review L2).
func TestAudit_L2_SinglesCappedAcrossAddresses(t *testing.T) {
	s := NewSummariser()
	t0 := time.Date(2026, 12, 14, 19, 31, 0, 0, time.UTC)
	singles := 0
	const addrs = MaxSingles + 150
	for i := 0; i < addrs; i++ {
		if single, _ := s.Note(t0, ClientKey(fmt.Sprintf("2001:db8:%x::1", i)), "unauthorized", 10); single {
			singles++
		}
	}
	if singles != MaxSingles {
		t.Fatalf("%d single lines, want %d", singles, MaxSingles)
	}
	counted := 0
	for _, m := range s.Flush(t0.Add(time.Minute)) {
		counted += m.Count
	}
	if counted != addrs-MaxSingles {
		t.Fatalf("%d counted, want %d", counted, addrs-MaxSingles)
	}
	if single, _ := s.Note(t0.Add(time.Minute), "198.51.100.1", "unauthorized", 10); !single {
		t.Fatal("the cap did not reset with the minute")
	}
}
