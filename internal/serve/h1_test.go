package serve_test

import (
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// twoHosts rewrites the fixture's trust for app-host-01 and app-host-02 (both sops_config) with
// the given .sops.yaml rules, stamped and signed, before start. h2 is app-host-02's own key.
func (f *fixture) twoHosts(rules func(h2 string) []testkit.Rule) {
	f.t.Helper()
	_, h2 := testkit.NewAgeKey(f.t, true)
	f.repo.WriteSopsYAML(rules(h2)...)
	pol := string(f.repo.ReadFile(".mintmark/policy.yaml"))
	pol = strings.Replace(pol, "\nhosts:\n", "\nhosts:\n  app-host-02:\n    recipients: sops_config\n", 1)
	f.repo.WriteFile(".mintmark/policy.yaml", []byte(pol))
	f.repo.StampPolicy()
	f.sign()
}

// TestMint_H1_ServiceCannotSteerRecipients: phase 6 review H1, the reviewer's attack. An
// operator-signed .sops.yaml lists an unanchored rule for app-host-02 first. A token for
// app-host-01 alone asks for host app-host-01 with service "app-host-02", whose path matches that
// rule. The minter refuses, minting and in the dry run, with the same 403 as a host the token
// may not use, and logs the cause only; nothing is encrypted to app-host-02's key.
func TestMint_H1_ServiceCannotSteerRecipients(t *testing.T) {
	f := newFixture(t)
	f.twoHosts(func(h2 string) []testkit.Rule {
		return []testkit.Rule{
			{PathRegex: `app-host-02/`, Age: []string{h2, f.opAge}},
			{PathRegex: `^hosts/app-host-01/`, Age: []string{f.host, f.opAge}},
		}
	})
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	req := func(service string, dry bool) []byte {
		name := strings.ToUpper(strings.ReplaceAll(service, "-", "_")) + "_X"
		d := ""
		if dry {
			d = `"dry_run":true,`
		}
		return []byte(`{"host":"app-host-01","service":"` + service + `",` + d + `"secrets":[{"name":"` + name + `","type":"hex","bytes":16,"rotation":"allowed"}]}`)
	}
	other := m.Mint(tok, []byte(`{"host":"app-host-02","service":"myapp","secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`))
	for _, dry := range []bool{false, true} {
		r := m.Mint(tok, req("app-host-02", dry))
		if r.Status != 403 {
			t.Fatalf("steered request (dry run %v): %d %s", dry, r.Status, r.Body)
		}
		if strings.Replace(string(r.Body), requestIDOf(r.Body), "", 1) != strings.Replace(string(other.Body), requestIDOf(other.Body), "", 1) {
			t.Errorf("steered refusal differs from an unpermitted host's:\n%s\n%s", r.Body, other.Body)
		}
	}
	m.WaitEvents("mint", 3) // the log is read as the minter writes it
	var causes int
	for _, l := range logLines(t, m, "mint") {
		if c, _ := l["cause"].(string); strings.Contains(c, "other recipients than host app-host-01") {
			causes++
		}
	}
	if causes != 2 {
		t.Errorf("want the cause logged for both refusals, got %d:\n%s", causes, m.Output())
	}
	// The host's own paths still mint.
	mintOK(t, m, tok, string(req("myapp", false)))
}

// TestMint_H1_SplitRuleSameRecipients: several rules for one host's paths are fine when they
// give the same keys as its sample path.
func TestMint_H1_SplitRuleSameRecipients(t *testing.T) {
	f := newFixture(t)
	f.twoHosts(func(h2 string) []testkit.Rule {
		return []testkit.Rule{
			{PathRegex: `^hosts/app-host-02/`, Age: []string{h2, f.opAge}},
			{PathRegex: `^hosts/app-host-01/secrets/db/`, Age: []string{f.host, f.opAge}},
			{PathRegex: `^hosts/app-host-01/`, Age: []string{f.host, f.opAge}},
		}
	})
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	mintOK(t, m, tok, `{"host":"app-host-01","service":"db","secrets":[{"name":"DB_PASSWORD","type":"hex","bytes":16,"rotation":"allowed"}]}`)
}
