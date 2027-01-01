package serve_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// fixture is a minter's inputs: a repository with a signed policy and .sops.yaml, a data
// directory trusting one operator key, and a configuration.
type fixture struct {
	t                 *testing.T
	repo              *testkit.Repo
	op                testkit.OperatorKey
	data              string
	config            string
	host              string // app-host-01's age recipient
	hostKey, opAgeKey string // age identity files: app-host-01's and the operator recipient's
	opAge             string // the operator recipient

	sopsConfig string   // --sops-config; empty: the repository's .sops.yaml
	env        []string // added to the minter's environment
}

const baseConfig = "name: mint-01\nrepository: " + testkit.TestRepository + "\nlisten: \"{{listen}}\"\n"

func newFixture(t *testing.T) *fixture {
	t.Helper()
	testkit.UseHybridKeygen(t) // the minters generate their keys: post-quantum ones (issue #64)
	f := &fixture{t: t, repo: testkit.NewRepo(t), op: testkit.NewOperatorKey(t), data: t.TempDir(), config: baseConfig}
	f.hostKey, f.host = testkit.NewAgeKey(t, true)
	f.opAgeKey, f.opAge = testkit.NewAgeKey(t, true)
	opR := f.opAge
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
		SopsConfig: sops, DataDir: f.data, Env: f.env}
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

// configFile writes the fixture's configuration for a command that does not listen.
func (f *fixture) configFile() string {
	f.t.Helper()
	p := filepath.Join(f.t.TempDir(), "mintmark.yaml")
	if err := os.WriteFile(p, []byte(strings.ReplaceAll(f.config, "{{listen}}", "127.0.0.1:1")), 0o600); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// createToken runs mintmark token create against the fixture and returns the token, which the
// leak checks then look for in every later output.
func (f *fixture) createToken(name string, args ...string) string {
	f.t.Helper()
	sops := f.sopsConfig
	if sops == "" {
		sops = f.repo.Path(".sops.yaml")
	}
	res := testkit.Run(f.t, f.data, append([]string{"token", "create", "--name", name, "--config", f.configFile(),
		"--policy", f.repo.Path(".mintmark/policy.yaml"), "--sops-config", sops, "--data-dir", f.data}, args...)...)
	tok := strings.TrimSpace(string(res.Stdout))
	if res.Code != 0 || !tokens.Grammar.MatchString(tok) {
		f.t.Fatalf("token create: exit %d\n%s", res.Code, res.Stderr)
	}
	testkit.RegisterValue(f.t, tok)
	return tok
}

// storeToken writes a new token straight into the data directory's store, for a minter whose
// policy token create would refuse. change, if not nil, edits the entry first.
func (f *fixture) storeToken(name string, change func(*tokens.Token)) string {
	f.t.Helper()
	id, tok, hash, err := tokens.New()
	if err != nil {
		f.t.Fatal(err)
	}
	err = tokens.Update(f.data, func(s *tokens.Store) error {
		t := tokens.Token{ID: id, Name: name, SHA256: hash, Hosts: []string{"app-host-01"}, Created: tokens.Time(time.Now().Add(-time.Hour))}
		if change != nil {
			change(&t)
		}
		s.Tokens = append(s.Tokens, t)
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
	testkit.RegisterValue(f.t, tok)
	return tok
}

// tokenRun runs a mintmark token subcommand on the fixture's data directory.
func (f *fixture) tokenRun(sub string, args ...string) testkit.Result {
	f.t.Helper()
	return testkit.Run(f.t, f.data, append([]string{"token", sub, "--data-dir", f.data}, args...)...)
}
