package archtest

import "testing"

// TestCICanary fails on purpose. It lives only on a throwaway branch, to show that CI marks a
// pull request with a failing test as failed (spec SC-006, task T049). It is never merged.
func TestCICanary(t *testing.T) {
	t.Fatal("deliberate failure: CI must mark this pull request as failed")
}
