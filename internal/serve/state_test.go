package serve

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/testkit"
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

// TestTrust_FR011_RealCopySurvivesUntilRelease: phase 2 review L3. With a real loaded
// .sops.yaml, not a counted Close: a request holding the trust can still look up recipients after
// a reload replaces it, the private copy on disk is still there, and it is deleted when that
// request releases it.
func TestTrust_FR011_RealCopySurvivesUntilRelease(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	copies := func() []string {
		m, err := filepath.Glob(filepath.Join(tmp, "mintmark-sops-*", ".sops.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	load := func(rule string) *trustRef {
		_, r := testkit.NewAgeKey(t, true)
		rules, err := sopsrules.Load([]byte("creation_rules:\n  - path_regex: '" + rule + "'\n    age: '" + r + "'\n"))
		if err != nil {
			t.Fatal(err)
		}
		return newTrustRef(&policy.Loaded{Rules: rules})
	}
	var st state
	st.swapTrust(load("^hosts/app-host-01/"))
	held := st.acquireTrust()
	st.swapTrust(load("^hosts/app-host-02/"))
	if n := len(copies()); n != 2 {
		t.Fatalf("%d private .sops.yaml copies after the swap, want 2 (the held one kept)", n)
	}
	if _, err := held.loaded.Rules.RecipientsFor("hosts/app-host-01/secrets/myapp/X.env.sops"); err != nil {
		t.Fatalf("the held trust lost its rules after the swap: %v", err)
	}
	held.release()
	if n := len(copies()); n != 1 {
		t.Fatalf("%d private copies after the last holder released the old trust, want 1", n)
	}
	st.swapTrust(nil)
	if n := len(copies()); n != 0 {
		t.Fatalf("%d private copies after clearing the trust, want 0", n)
	}
}

// TestTrust_L4_ReadsOnlyFixedFields: phase 2 review L4. The trust load reads one configuration
// field, repository (loadTrustFiles' only configuration input), and a reload may not change it,
// so a request pairing a trust with a newer configuration never pairs mismatched ones.
func TestTrust_L4_ReadsOnlyFixedFields(t *testing.T) {
	a := &config.Config{Name: "mint-01", Repository: "acme/infra", Listen: ":8080"}
	b := *a
	b.Repository = "acme/other"
	if got := a.FixedFieldsDiffer(&b); len(got) != 1 || got[0] != "repository" {
		t.Fatalf("FixedFieldsDiffer on a repository change = %v, want [repository]", got)
	}
}

// TestTrust_L2_ReasonsTravelWithTrust: phase 2 review L2. Readiness and its reasons are one
// value: a trust in force has no reasons, not ready has the reasons last set, and shutdown's
// clearing leaves neither.
func TestTrust_L2_ReasonsTravelWithTrust(t *testing.T) {
	var st state
	var closed atomic.Int32
	st.setNotReady([]string{"no operator key"})
	if st.ready() || len(st.notReadyReasons()) != 1 {
		t.Fatalf("not ready: ready=%v reasons=%v", st.ready(), st.notReadyReasons())
	}
	st.swapTrust(testTrust(&closed))
	if !st.ready() || st.notReadyReasons() != nil {
		t.Fatalf("ready: ready=%v reasons=%v", st.ready(), st.notReadyReasons())
	}
	st.swapTrust(nil)
	if st.ready() || st.notReadyReasons() != nil || closed.Load() != 1 {
		t.Fatalf("cleared: ready=%v reasons=%v closed=%d", st.ready(), st.notReadyReasons(), closed.Load())
	}
}
