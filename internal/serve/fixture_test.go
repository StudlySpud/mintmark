package serve_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// fixture is a minter's inputs: a repository with a signed policy and .sops.yaml, a data
// directory trusting one operator key, and a configuration.
type fixture struct {
	t      *testing.T
	repo   *testkit.Repo
	op     testkit.OperatorKey
	data   string
	config string
	host   string // app-host-01's age recipient

	sopsConfig string // --sops-config; empty: the repository's .sops.yaml
}

const baseConfig = "name: mint-01\nrepository: " + testkit.TestRepository + "\nlisten: \"{{listen}}\"\n"

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, repo: testkit.NewRepo(t), op: testkit.NewOperatorKey(t), data: t.TempDir(), config: baseConfig}
	_, f.host = testkit.NewAgeKey(t, true)
	_, opR := testkit.NewAgeKey(t, true)
	f.repo.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{f.host, opR}})
	f.repo.WritePolicy(`output:
  path_template: "hosts/{host}/secrets/{service}/{name}.env.sops"
sops_config_file: /repo/.sops.yaml
operator_recipients:
  - ` + opR + `
hosts:
  app-host-01:
    recipients: sops_config
`)
	f.sign()
	f.trustOperator(f.op.PublicKey)
	return f
}

// sign signs the policy and .sops.yaml with the operator key.
func (f *fixture) sign() {
	f.t.Helper()
	testkit.SignFile(f.t, f.repo, ".mintmark/policy.yaml", f.op.Signer(), testkit.NSPolicy)
	testkit.SignFile(f.t, f.repo, ".sops.yaml", f.op.Signer(), testkit.NSSops)
}

// trustOperator writes the data directory's operator_signers with the given keys.
func (f *fixture) trustOperator(pubs ...string) {
	f.t.Helper()
	var b strings.Builder
	for _, p := range pubs {
		b.WriteString(testkit.OperatorSigner(p) + "\n")
	}
	if err := os.WriteFile(filepath.Join(f.data, "operator_signers"), []byte(b.String()), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) opts() testkit.ServeOptions {
	sops := f.sopsConfig
	if sops == "" {
		sops = f.repo.Path(".sops.yaml")
	}
	return testkit.ServeOptions{Config: f.config, Policy: f.repo.Path(".mintmark/policy.yaml"),
		SopsConfig: sops, DataDir: f.data}
}

// start starts the minter and waits until it answers.
func (f *fixture) start() *testkit.Minter {
	f.t.Helper()
	return testkit.StartServe(f.t, f.opts())
}

// logLines returns every JSON log line with the given event, decoded.
func logLines(t *testing.T, m *testkit.Minter, event string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(string(m.Output()), "\n") {
		if !strings.HasPrefix(l, "{") {
			continue
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatalf("log line is not JSON: %v", err)
		}
		if v["event"] == event {
			out = append(out, v)
		}
	}
	return out
}

// waitExit waits for a minter expected to stop at startup and returns its code and output.
func waitExit(t *testing.T, o testkit.ServeOptions) (int, string) {
	t.Helper()
	m := testkit.RunServe(t, o)
	code := m.Wait(30 * time.Second)
	return code, string(m.Output())
}
