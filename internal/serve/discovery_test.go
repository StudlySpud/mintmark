package serve_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/mint"
	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// twoHostPolicy writes a policy naming app-host-01 (recipients from .sops.yaml) and, when
// withSecond, app-host-02 (its own list), stamped and signed.
func twoHostPolicy(t *testing.T, f *fixture, withSecond bool) {
	t.Helper()
	pol := "output:\n  path_template: \"hosts/{host}/secrets/{service}/{name}.env.sops\"\nsops_config_file: /repo/.sops.yaml\n" +
		"operator_recipients:\n  - " + f.opAge + "\nhosts:\n  app-host-01:\n    recipients: sops_config\n"
	if withSecond {
		_, second := testkit.NewAgeKey(t, true)
		pol += "  app-host-02:\n    recipients:\n      - " + second + "\n      - " + f.opAge + "\n"
		f.repo.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{f.host, f.opAge}},
			testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{second, f.opAge}})
	} else {
		f.repo.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{f.host, f.opAge}})
	}
	f.repo.WritePolicy(pol)
	f.repo.StampPolicy()
	f.sign()
}

type hostsAnswer struct {
	Hosts []struct {
		Name         string `json:"name"`
		PathTemplate string `json:"path_template"`
	} `json:"hosts"`
	Policy struct {
		Serial uint64 `json:"serial"`
		SHA256 string `json:"sha256"`
		Signer string `json:"signer"`
	} `json:"policy"`
	SopsConfig *struct {
		SHA256 string `json:"sha256"`
		Signer string `json:"signer"`
	} `json:"sops_config"`
}

func getHosts(t *testing.T, m *testkit.Minter, tok string) hostsAnswer {
	t.Helper()
	r := m.Do("GET", "/v1/hosts", tok, "", nil)
	if r.Status != 200 {
		t.Fatalf("/v1/hosts: %d %s\n%s", r.Status, r.Body, m.Output())
	}
	var h hostsAnswer
	dec := json.NewDecoder(strings.NewReader(string(r.Body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		t.Fatalf("/v1/hosts body %s: %v", r.Body, err)
	}
	return h
}

func hostNames(h hostsAnswer) []string {
	var out []string
	for _, x := range h.Hosts {
		out = append(out, x.Name)
	}
	return out
}

// TestDiscovery_US6_AC1_HostsForToken: /v1/hosts lists exactly the token's hosts the loaded
// policy names, sorted, each with its path template, and the loaded trust files' hashes and
// signers; a host a reload drops disappears, and one the policy never named is never listed.
func TestDiscovery_US6_AC1_HostsForToken(t *testing.T) {
	f := newFixture(t)
	twoHostPolicy(t, f, true)
	tok := f.storeToken("agent", func(tk *tokens.Token) { tk.Hosts = []string{"lab-host", "app-host-02", "app-host-01"} })
	only := f.storeToken("other", nil) // app-host-01 alone
	m := f.start()
	h := getHosts(t, m, tok)
	if got := hostNames(h); !reflect.DeepEqual(got, []string{"app-host-01", "app-host-02"}) {
		t.Fatalf("hosts %v", got)
	}
	if h.Hosts[1].PathTemplate != "hosts/app-host-02/secrets/{service}/{name}.env.sops" {
		t.Errorf("path_template %q", h.Hosts[1].PathTemplate)
	}
	pol, sops := f.repo.Path(".mintmark/policy.yaml"), f.repo.Path(".sops.yaml")
	if h.Policy.Serial != policySerial(t, f) || h.Policy.SHA256 != fileSHA(t, pol) || h.Policy.Signer == "" ||
		h.SopsConfig == nil || h.SopsConfig.SHA256 != fileSHA(t, sops) || h.SopsConfig.Signer == "" {
		t.Errorf("trust files: %+v %+v", h.Policy, h.SopsConfig)
	}
	if got := hostNames(getHosts(t, m, only)); !reflect.DeepEqual(got, []string{"app-host-01"}) {
		t.Errorf("the other token sees %v", got)
	}
	// A reload drops app-host-02.
	twoHostPolicy(t, f, false)
	if ev := hup(t, m, "config_reload"); ev["outcome"] != "applied" {
		t.Fatalf("config_reload: %v", ev)
	}
	h = getHosts(t, m, tok)
	if got := hostNames(h); !reflect.DeepEqual(got, []string{"app-host-01"}) || h.Policy.SHA256 != fileSHA(t, pol) {
		t.Errorf("after the reload: %v %s", got, h.Policy.SHA256)
	}
	if lines := m.AuditLines(); len(lines) != 1 || lines[0]["event"] != "config_reload" {
		t.Errorf("discovery made audit events: %v", lines)
	}
}

// TestDiscovery_US6_AC2_Types: /v1/types is internal/mint's table, which validation reads, in
// F3's order.
func TestDiscovery_US6_AC2_Types(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent", nil)
	m := f.start()
	r := m.Do("GET", "/v1/types", tok, "", nil)
	var got struct {
		Types []struct {
			Type      string  `json:"type"`
			Parameter *string `json:"parameter"`
			Min       *int    `json:"min"`
			Max       *int    `json:"max"`
			Output    string  `json:"output"`
		} `json:"types"`
	}
	dec := json.NewDecoder(strings.NewReader(string(r.Body)))
	dec.DisallowUnknownFields()
	if r.Status != 200 || dec.Decode(&got) != nil || len(got.Types) != len(mint.Types) {
		t.Fatalf("/v1/types: %d %s", r.Status, r.Body)
	}
	for i, ti := range mint.Types {
		g := got.Types[i]
		if g.Type != ti.Type || g.Output != ti.Output {
			t.Errorf("entry %d: %+v, want %+v", i, g, ti)
		}
		if ti.Parameter == "" {
			if g.Parameter != nil || g.Min != nil || g.Max != nil {
				t.Errorf("%s: parameter %v %v %v, want nulls", ti.Type, g.Parameter, g.Min, g.Max)
			}
		} else if g.Parameter == nil || *g.Parameter != ti.Parameter || *g.Min != ti.Min || *g.Max != ti.Max {
			t.Errorf("%s: wrong parameter or bounds", ti.Type)
		}
	}
	if !strings.Contains(string(r.Body), `"parameter":null,"min":null,"max":null`) {
		t.Errorf("uuid's nulls are not written as null: %s", r.Body)
	}
}

// TestDiscovery_US6_AC4_NotReady: on a minter that is not ready, the discovery routes answer as a
// mint does (401 without a valid token, then 503 not_ready), and openapi.json still answers.
// Refusals before a valid token are attempts; nothing reaches audit.jsonl.
func TestDiscovery_US6_AC4_NotReady(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent", nil)
	f.trustOperator() // no operator key: not ready
	m := f.start()
	for _, p := range []string{"/v1/hosts", "/v1/types"} {
		if r := m.Do("GET", p, "", "", nil); r.Status != 401 {
			t.Errorf("%s without a token: %d", p, r.Status)
		}
		if r := m.Do("GET", p, tok, "", nil); r.Status != 503 || !strings.Contains(string(r.Body), `"error":"not_ready"`) {
			t.Errorf("%s with a token: %d %s", p, r.Status, r.Body)
		}
		if r := m.Do("POST", p, tok, "", nil); r.Status != 405 {
			t.Errorf("POST %s: %d", p, r.Status)
		}
	}
	if r := m.Do("GET", "/v1/openapi.json", "", "", nil); r.Status != 200 || !json.Valid(r.Body) {
		t.Errorf("openapi.json: %d", r.Status)
	}
	m.WaitEvents("attempt", 2)
	if n := len(m.AttemptLines()); n != 2 {
		t.Errorf("%d attempts, want the two token-less requests", n)
	}
	if lines := m.AuditLines(); len(lines) != 0 {
		t.Errorf("audit.jsonl: %v", lines)
	}
}
