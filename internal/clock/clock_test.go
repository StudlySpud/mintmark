package clock

import (
	"testing"
	"time"
)

// TestFake_AdvanceAndTickers: Now moves only by Advance; a ticker fires once per Advance that
// passes its time, drops ticks nobody took, and never fires after Stop.
func TestFake_AdvanceAndTickers(t *testing.T) {
	start := time.Date(2026, 12, 14, 19, 0, 0, 0, time.UTC)
	f := NewFake(start)
	tk := f.NewTicker(30 * time.Second)
	f.Advance(29 * time.Second)
	select {
	case <-tk.C():
		t.Fatal("fired early")
	default:
	}
	f.Advance(time.Second)
	select {
	case got := <-tk.C():
		if !got.Equal(start.Add(30 * time.Second)) {
			t.Fatalf("tick at %v", got)
		}
	default:
		t.Fatal("did not fire at 30 s")
	}
	f.Advance(90 * time.Second) // passes three intervals: one tick, not three
	<-tk.C()
	select {
	case <-tk.C():
		t.Fatal("queued more than one tick")
	default:
	}
	tk.Stop()
	f.Advance(time.Hour)
	select {
	case <-tk.C():
		t.Fatal("fired after Stop")
	default:
	}
	if !f.Now().Equal(start.Add(29*time.Second + time.Second + 90*time.Second + time.Hour)) {
		t.Fatalf("Now %v", f.Now())
	}
}

// TestReal_IsTheSystemClock: Real reads the system time and its ticker ticks.
func TestReal_IsTheSystemClock(t *testing.T) {
	if d := time.Since(Real{}.Now()); d < 0 || d > time.Second {
		t.Fatalf("Real.Now is %s off", d)
	}
	tk := Real{}.NewTicker(10 * time.Millisecond)
	defer tk.Stop()
	select {
	case <-tk.C():
	case <-time.After(2 * time.Second):
		t.Fatal("no tick")
	}
}
