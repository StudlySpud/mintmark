package serve_test

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestServe_SC004_Performance: product spec N23. The minter starts and answers in under 1 s;
// a mint of 1 secret completes in under 1 s and of 32 secrets in under 5 s; idle after them, it
// holds under 50 MB of memory. Slow by nature, so skipped with -short; CI runs it.
func TestServe_SC004_Performance(t *testing.T) {
	if testing.Short() {
		t.Skip("performance: skipped with -short")
	}
	f := newFixture(t)
	tok := f.createToken("agent-perf", "--hosts", "app-host-01")

	began := time.Now()
	m := f.start()
	if d := time.Since(began); d > time.Second {
		t.Errorf("start to first answer: %s, want under 1 s", d)
	}
	t.Logf("idle memory after start: %.1f MB", float64(rssBytes(t, m))/(1<<20))

	one := `{"host":"app-host-01","service":"one","secrets":[{"name":"ONE_SECRET","type":"base64","bytes":32,"rotation":"allowed"}]}`
	began = time.Now()
	mintOK(t, m, tok, one)
	if d := time.Since(began); d > time.Second {
		t.Errorf("a mint of 1 secret: %s, want under 1 s", d)
	}

	var secrets []string
	for i := range 32 {
		secrets = append(secrets, fmt.Sprintf(`{"name":"MANY_SECRET_%02d","type":"alphanumeric","length":40,"rotation":"allowed"}`, i))
	}
	many := `{"host":"app-host-01","service":"many","secrets":[` + strings.Join(secrets, ",") + `]}`
	began = time.Now()
	if out := mintOK(t, m, tok, many); len(out.Files) != 32 {
		t.Fatalf("minted %d files, want 32", len(out.Files))
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("a mint of 32 secrets: %s, want under 5 s", d)
	}

	time.Sleep(time.Second) // idle
	if rss := rssBytes(t, m); rss > 50<<20 {
		t.Errorf("idle memory after the mints: %d MB, want under 50 MB", rss>>20)
	} else {
		t.Logf("idle memory after the mints: %.1f MB", float64(rss)/(1<<20))
	}
}

// rssBytes is the minter's resident memory, from /proc (Linux, as the operator-key tests are).
func rssBytes(t *testing.T, m *testkit.Minter) int64 {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", m.Pid()))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "VmRSS:"); ok {
			kb, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return kb << 10
		}
	}
	t.Fatal("no VmRSS in /proc status")
	return 0
}
