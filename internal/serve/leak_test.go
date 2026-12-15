package serve_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestMint_F8_NoValueAnywhere: US1 scenario 7, extended to every milestone 5 output (T054). At
// each log level (reached by a reload, since the start is detected from info lines), after mints
// that succeed, a dry run, refusals, a bad token, the health and
// discovery endpoints, a reload, mintmark healthcheck and mintmark minter-status, no generated
// value and no API token is in the log, in any response other than inside the encrypted file, in
// either command's output, or in any file of the data directory (audit.jsonl and attempts.jsonl
// included). Every value is learned by decrypting (testkit.DecryptValues registers it), the
// token is registered when created, and every response body is checked when the test ends.
func TestMint_F8_NoValueAnywhere(t *testing.T) {
	for _, level := range []string{"debug", "info", "warn", "error"} {
		t.Run(level, func(t *testing.T) { noValueAnywhere(t, level) })
	}
}

func noValueAnywhere(t *testing.T, level string) {
	f := newFixture(t)
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	m.WriteConfig(f.config + "log:\n  level: " + level + "\nlimits:\n  per_token_per_minute: 100\n")
	if ev := hup(t, m, "config_reload"); ev["outcome"] != "applied" {
		t.Fatalf("config_reload: %v", ev)
	}
	var files [][]byte
	for i := 0; i < 3; i++ {
		out := mintOK(t, m, tok, twoSecrets)
		for _, fl := range out.Files {
			testkit.DecryptValues(t, []byte(fl.File), f.hostKey)
			files = append(files, []byte(fl.Receipt))
		}
	}
	m.Mint(tok, []byte(`{"host":"app-host-01","service":"myapp","dry_run":true,"secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`))
	m.Mint(tok, []byte(`{"host":"app-host-01","service":"myapp","secrets":[{"name":"bad","type":"hex","bytes":16,"rotation":"allowed"}]}`))
	m.Mint(tok, []byte(`{"host":"app-host-09","service":"myapp","secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`))
	m.Mint(tok[:len(tok)-4]+"AAAA", []byte(`{}`))                  // a wrong token: an attempt line
	for _, path := range []string{"/readyz", "/v1/openapi.json"} { // /healthz is the constant "ok"
		if r := m.Do("GET", path, "", "", nil); r.Status != 200 {
			t.Errorf("GET %s: %d", path, r.Status)
		}
	}
	for _, path := range []string{"/v1/hosts", "/v1/types"} {
		if r := m.Do("GET", path, tok, "", nil); r.Status != 200 {
			t.Errorf("GET %s: %d", path, r.Status)
		}
	}
	// Both commands' outputs are leak-checked by testkit.Run.
	if r := testkit.Run(t, f.data, "healthcheck", "--config", m.ConfigPath()); r.Code != 0 {
		t.Errorf("healthcheck: exit %d\n%s", r.Code, r.Stderr)
	}
	if r := testkit.Run(t, f.data, "minter-status", "--server", m.URL, "--policy", f.repo.Path(".mintmark/policy.yaml"),
		"--sops-config", f.repo.Path(".sops.yaml")); r.Code != 0 {
		t.Errorf("minter-status: exit %d\n%s%s", r.Code, r.Stdout, r.Stderr)
	}
	m.Stop()
	testkit.CheckNoLeak(t, append(files, m.Output())...)
	seen := map[string]bool{}
	err := filepath.WalkDir(f.data, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		seen[d.Name()] = true
		testkit.CheckNoLeak(t, b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"audit.jsonl", "attempts.jsonl"} {
		if !seen[name] {
			t.Errorf("no %s in the data directory to check", name)
		}
	}
	if m.WaitEvents("mint", 6) != 6 {
		t.Errorf("%d mint lines for 6 requests (N18):\n%s", len(logLines(t, m, "mint")), testkit.Redact(m.Output()))
	}
}
