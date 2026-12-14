package serve

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/StudlySpud/mintmark/internal/policy"
)

func testTrust(closed *atomic.Int32) *trustRef {
	r := newTrustRef(&policy.Loaded{})
	r.close = func() error { closed.Add(1); return nil }
	return r
}

// TestTrust_FR011_ReleasedOnlyAfterLastHolder: a trust a request holds is not closed (its private
// .sops.yaml copy not deleted) when a reload replaces it; it closes exactly once, when the last
// holder releases it; and a request starting after the swap gets the new trust.
func TestTrust_FR011_ReleasedOnlyAfterLastHolder(t *testing.T) {
	var st state
	var closedA, closedB atomic.Int32
	a := testTrust(&closedA)
	st.swapTrust(a)
	h1, h2 := st.acquireTrust(), st.acquireTrust()
	if h1 != a || h2 != a {
		t.Fatal("did not acquire the current trust")
	}
	b := testTrust(&closedB)
	st.swapTrust(b)
	if closedA.Load() != 0 {
		t.Fatal("the replaced trust was closed while requests held it")
	}
	if got := st.acquireTrust(); got != b {
		t.Fatal("a request after the swap did not get the new trust")
	} else {
		got.release()
	}
	h1.release()
	if closedA.Load() != 0 {
		t.Fatal("closed with a holder left")
	}
	h2.release()
	if closedA.Load() != 1 {
		t.Fatalf("closed %d times after the last holder, want 1", closedA.Load())
	}
	if a.tryAcquire() {
		t.Fatal("a closed trust was acquired again")
	}
	if closedB.Load() != 0 {
		t.Fatal("the current trust was closed")
	}
	st.swapTrust(nil)
	if closedB.Load() != 1 || st.acquireTrust() != nil || st.ready() {
		t.Fatal("clearing the trust did not close it or still reports ready")
	}
}

// TestTrust_FR011_ConcurrentSwapsAndHolds: many requests acquiring and releasing while the trust
// is swapped repeatedly: every trust closes exactly once, and none while held (run with -race).
func TestTrust_FR011_ConcurrentSwapsAndHolds(t *testing.T) {
	var st state
	const swaps = 200
	closed := make([]atomic.Int32, swaps+1)
	held := make([]atomic.Int32, swaps+1)
	refs := make([]*trustRef, swaps+1)
	for i := range refs {
		i := i
		refs[i] = newTrustRef(&policy.Loaded{})
		refs[i].close = func() error {
			if held[i].Load() != 0 {
				t.Errorf("trust %d closed while held", i)
			}
			closed[i].Add(1)
			return nil
		}
	}
	index := map[*trustRef]int{}
	for i, r := range refs {
		index[r] = i
	}
	st.swapTrust(refs[0])
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				r := st.acquireTrust()
				if r == nil {
					continue
				}
				i := index[r]
				held[i].Add(1)
				held[i].Add(-1)
				r.release()
			}
		}()
	}
	for i := 1; i <= swaps; i++ {
		st.swapTrust(refs[i])
	}
	close(stop)
	wg.Wait()
	st.swapTrust(nil)
	for i := range closed {
		if closed[i].Load() != 1 {
			t.Errorf("trust %d closed %d times", i, closed[i].Load())
		}
	}
}
