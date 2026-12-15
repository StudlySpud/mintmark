package serve

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/audit"
	"github.com/StudlySpud/mintmark/internal/config"
)

// recordFiles is the in-process minter's record files: audit.jsonl's lines, and the lines and
// total size of attempts.jsonl and its rotations.
func recordFiles(t *testing.T, dir string) (auditLines, attemptLines int, attemptBytes int64) {
	t.Helper()
	count := func(p string) (int, int64) {
		b, err := os.ReadFile(p)
		if os.IsNotExist(err) {
			return 0, 0
		}
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, c := range b {
			if c == '\n' {
				n++
			}
		}
		return n, int64(len(b))
	}
	auditLines, _ = count(filepath.Join(dir, audit.AuditFile))
	for _, suffix := range []string{"", ".1", ".2", ".3", ".4", ".5"} {
		n, size := count(filepath.Join(dir, audit.AttemptsFile+suffix))
		attemptLines += n
		attemptBytes += size
	}
	return
}

// TestServe_SC008_FloodSummarised: 100,000 junk-token requests from one address in one minute add
// nothing to audit.jsonl, and only auth_failures_per_ip_per_minute single lines plus one summary
// to the attempts record and to stdout, far under the 60 MiB the rotation allows.
func TestServe_SC008_FloodSummarised(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: 100,000 requests")
	}
	l := newLimited(t, defaultLimits)
	dir := l.s.opts.DataDir
	l.s.log.SetRecordDir(dir)
	const n = 100000
	for i := 0; i < n; i++ {
		l.do(junkToken, "203.0.113.99:1")
	}
	l.s.writeSummaries(l.s.attempts.Flush(l.fc.Now().Add(time.Minute)))
	auditLines, attemptLines, size := recordFiles(t, dir)
	if auditLines != 0 {
		t.Errorf("%d lines in audit.jsonl from refused attempts", auditLines)
	}
	limit := defaultLimits.AuthFailuresPerIPPerMinute
	if attemptLines != limit+1 || size > 60<<20 {
		t.Errorf("attempts record: %d lines, %d bytes; want %d lines", attemptLines, size, limit+1)
	}
	singles, sums := logEvents(t, l.logs.String(), "attempt"), logEvents(t, l.logs.String(), "attempts_summary")
	if len(singles) != limit || len(sums) != 1 || sums[0]["count"] != float64(n-limit) {
		t.Errorf("stdout: %d attempt and %d summary lines (%v), want %d and 1 counting %d", len(singles), len(sums), sums, limit, n-limit)
	}
}

// TestServe_FloodManyAddresses: a flood from more addresses than the summariser keeps, each
// under its own limit, is bounded too: at most MaxSingles single lines and MaxKeys summaries plus
// one "other" a minute, about 1,600 lines (phase 4 re-review).
func TestServe_FloodManyAddresses(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: many addresses")
	}
	l := newLimited(t, config.Limits{PerTokenPerMinute: 30, GlobalPerMinute: 120, AuthFailuresPerIPPerMinute: 3})
	dir := l.s.opts.DataDir
	l.s.log.SetRecordDir(dir)
	const addrs, each = 5000, 3
	for a := 0; a < addrs; a++ {
		for i := 0; i < each; i++ {
			l.do(junkToken, fmt.Sprintf("10.%d.%d.%d:1", a>>16&255, a>>8&255, a&255))
		}
	}
	l.s.writeSummaries(l.s.attempts.Flush(l.fc.Now().Add(time.Minute)))
	_, attemptLines, _ := recordFiles(t, dir)
	// The bound the contract states, written out so a change to the constants shows here.
	if max := 1601; attemptLines > max || attemptLines < audit.MaxSingles {
		t.Errorf("%d lines in the attempts record for %d attempts, want at most %d", attemptLines, addrs*each, max)
	}
	var counted float64
	for _, s := range logEvents(t, l.logs.String(), "attempts_summary") {
		counted += s["count"].(float64)
	}
	if singles := len(logEvents(t, l.logs.String(), "attempt")); singles+int(counted) != addrs*each {
		t.Errorf("%d single and %v counted attempts, want %d in all", singles, counted, addrs*each)
	}
}
