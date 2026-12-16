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
// a mint of 1 secret completes in under 1 s and of 32 secrets in under 5 s; idle after them, its
// own working memory is under 25 MB and its total under 80 MB (N23 as changed for milestone 6,
// issue #33: most of the total is the loaded code of SOPS's libraries, which grows as the one
// binary gains roles, so the working memory is the tight limit). SC-005: /healthz and /readyz each answer in under 50 ms, and
// mintmark healthcheck exits within 5 s. Slow by nature, so skipped with -short; CI runs it.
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
	logMemory(t, m, "after start")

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

	// SC-005: after one warm-up request, every answer of five is under 50 ms.
	for _, path := range []string{"/healthz", "/readyz"} {
		for i := range 6 {
			began = time.Now()
			resp, err := m.Client().Get(m.URL + path)
			if err != nil {
				t.Fatalf("GET %s: %v", path, err)
			}
			resp.Body.Close()
			if d := time.Since(began); i > 0 && d > 50*time.Millisecond {
				t.Errorf("GET %s: %s, want under 50 ms", path, d)
			}
		}
	}
	began = time.Now()
	if r := testkit.Run(t, f.data, "healthcheck", "--config", m.ConfigPath()); r.Code != 0 {
		t.Errorf("healthcheck: exit %d\n%s", r.Code, r.Stderr)
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("mintmark healthcheck: %s, want under 5 s", d)
	}

	time.Sleep(time.Second) // idle
	total, working := logMemory(t, m, "after the mints")
	if working > maxIdleWorking {
		t.Errorf("idle working memory after the mints: %d MB, want under %d MB (N23)", working>>20, maxIdleWorking>>20)
	}
	if total > maxIdleTotal {
		t.Errorf("idle memory after the mints: %d MB in total, want under %d MB (N23)", total>>20, maxIdleTotal>>20)
	}
}

// The idle-memory limits (milestone 6 research R15): the minter's own working memory is held
// tight; the total, mostly the binary's mapped code, has room to grow with the binary's roles.
const (
	maxIdleWorking = 25 << 20
	maxIdleTotal   = 80 << 20
)

// logMemory logs the minter's resident memory, the total (VmRSS) beside its working memory
// (RssAnon) and the program's own mapped code (RssFile), so a failure says which grew; and
// returns the total and the working memory in bytes.
func logMemory(t *testing.T, m *testkit.Minter, when string) (total, working int64) {
	t.Helper()
	v := procStatus(t, m)
	mb := func(k string) float64 { return float64(v[k]) / (1 << 20) }
	t.Logf("idle memory %s: %.1f MB total (working memory %.1f MB, program code %.1f MB)",
		when, mb("VmRSS"), mb("RssAnon"), mb("RssFile"))
	return v["VmRSS"], v["RssAnon"]
}

// procStatus reads the minter's memory figures, in bytes, from /proc (Linux, as the
// operator-key tests are).
func procStatus(t *testing.T, m *testkit.Minter) map[string]int64 {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", m.Pid()))
	if err != nil {
		t.Fatal(err)
	}
	v := map[string]int64{}
	for _, l := range strings.Split(string(b), "\n") {
		k, val, ok := strings.Cut(l, ":")
		if !ok || (k != "VmRSS" && k != "RssAnon" && k != "RssFile") {
			continue
		}
		kb, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(val), " kB"), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		v[k] = kb << 10
	}
	if _, ok := v["VmRSS"]; !ok {
		t.Fatal("no VmRSS in /proc status")
	}
	return v
}
