package serve_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// addHost adds an inline host to the fixture's policy, with the matching .sops.yaml rule, and
// signs both again (before start).
func (f *fixture) addHost(name string) {
	f.t.Helper()
	_, r := testkit.NewAgeKey(f.t, true)
	f.repo.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{f.host, f.opAge}},
		testkit.Rule{PathRegex: `^hosts/` + name + `/`, Age: []string{r, f.opAge}})
	pol := string(f.repo.ReadFile(".mintmark/policy.yaml"))
	entry := "  " + name + ":\n    recipients:\n      - " + r + "\n      - " + f.opAge + "\n"
	pol = strings.Replace(pol, "\nhosts:\n", "\nhosts:\n"+entry, 1)
	f.repo.WriteFile(".mintmark/policy.yaml", []byte(pol))
	f.repo.StampPolicy()
	f.sign()
}

// TestMint_Steps: the processing order of contract mint-api.md steps 3 to 7, each with its one
// response, and the dry run. Phase 7 adds the full tables (T050 to T053).
func TestMint_Steps(t *testing.T) {
	f := newFixture(t)
	f.addHost("app-host-02")
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	one := func(host string) string {
		return `{"host":"` + host + `","service":"myapp","secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`
	}
	for _, c := range []struct {
		name, ctype, body string
		status            int
		code              string
	}{
		{"no content type", "", one("app-host-01"), 415, "unsupported_media_type"},
		{"text/plain", "text/plain", one("app-host-01"), 415, "unsupported_media_type"},
		{"json with latin-1", "application/json; charset=latin-1", one("app-host-01"), 415, "unsupported_media_type"},
		{"too large", "application/json", `{"host":"` + strings.Repeat("a", 16400) + `"}`, 413, "too_large"},
		{"unknown field", "application/json", `{"hostname":"app-host-01"}`, 400, "invalid_request"},
		{"host in no policy", "application/json", one("app-host-09"), 403, "host_not_permitted"},
		{"host not the token's", "application/json", one("app-host-02"), 403, "host_not_permitted"},
	} {
		r := m.Do("POST", "/v1/mint", tok, c.ctype, []byte(c.body))
		var e map[string]string
		json.Unmarshal(r.Body, &e)
		if r.Status != c.status || e["error"] != c.code || e["request_id"] == "" {
			t.Errorf("%s: %d %s, want %d %s", c.name, r.Status, r.Body, c.status, c.code)
		}
	}
	// One 403 for both causes (F27).
	a := m.Mint(tok, []byte(one("app-host-09")))
	b := m.Mint(tok, []byte(one("app-host-02")))
	if strings.Replace(string(a.Body), requestIDOf(a.Body), "", 1) != strings.Replace(string(b.Body), requestIDOf(b.Body), "", 1) {
		t.Errorf("unknown host and unpermitted host answer differently:\n%s\n%s", a.Body, b.Body)
	}
	for _, ct := range []string{"application/json", "application/json; charset=utf-8", "application/json;charset=UTF-8"} {
		if r := m.Do("POST", "/v1/mint", tok, ct, []byte(one("app-host-01"))); r.Status != 201 {
			t.Errorf("Content-Type %q: %d %s", ct, r.Status, r.Body)
		}
	}
	dry := m.Mint(tok, []byte(`{"host":"app-host-01","service":"myapp","dry_run":true,"secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`))
	var d struct {
		DryRun bool                `json:"dry_run"`
		Files  []map[string]string `json:"files"`
	}
	if err := json.Unmarshal(dry.Body, &d); err != nil || dry.Status != 200 || !d.DryRun || len(d.Files) != 1 ||
		d.Files[0]["path"] != "hosts/app-host-01/secrets/myapp/MYAPP_X.env.sops" || d.Files[0]["file"] != "" || d.Files[0]["receipt"] != "" {
		t.Errorf("dry run: %d %s", dry.Status, dry.Body)
	}
	m.WaitEvents("mint", 13)
	outcomes := map[string]int{}
	for _, l := range logLines(t, m, "mint") {
		outcomes[asString(l["outcome"])]++
	}
	if outcomes["validated"] != 1 || outcomes["minted"] != 3 || outcomes["refused"] != 9 {
		t.Errorf("mint lines by outcome: %v", outcomes)
	}
}

func requestIDOf(body []byte) string {
	var e map[string]string
	json.Unmarshal(body, &e)
	return e["request_id"]
}
