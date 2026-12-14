package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// opRepo is a repository with a good policy and .sops.yaml for app-host-01, app-host-02
// (sops_config) and lab-host (inline), as in US1 scenario 1, with real age recipients.
type opRepo struct {
	*testkit.Repo
	op, a, b, lab, classic string
	opAge                  string // the age identity file for op, which sops finds through SOPS_AGE_KEY_FILE
}

func newOpRepo(t *testing.T) *opRepo {
	t.Helper()
	r := &opRepo{Repo: testkit.NewRepo(t)}
	r.opAge, r.op = testkit.NewAgeKey(t, true)
	_, r.a = testkit.NewAgeKey(t, true)
	_, r.b = testkit.NewAgeKey(t, true)
	_, r.lab = testkit.NewAgeKey(t, true)
	_, r.classic = testkit.NewAgeKey(t, false)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r.b, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	r.WritePolicy(r.policy()) // after .sops.yaml: it records its hash (F86)
	return r
}

func (r *opRepo) policy() string {
	return `output:
  path_template: "hosts/{host}/secrets/{service}/{name}.env.sops"
sops_config_file: /repo/.sops.yaml
operator_recipients:
  - ` + r.op + `
hosts:
  app-host-01:
    recipients: sops_config
  app-host-02:
    recipients: sops_config
  lab-host:
    recipients:
      - ` + r.lab + `
      - ` + r.op + `
`
}

// result is one in-process run of the binary's entry point.
type result struct {
	code           int
	stdout, stderr string
}

func (r result) all() string { return r.stdout + r.stderr }

// mm runs mintmark with args in-process. Standard input is not a terminal.
func mm(t *testing.T, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return result{code, out.String(), errOut.String()}
}

// wantCode fails the test unless the run exited with code, showing its output.
func wantCode(t *testing.T, r result, code int, what string) {
	t.Helper()
	if r.code != code {
		t.Fatalf("%s: exit %d, want %d\n%s", what, r.code, code, r.all())
	}
}

// wantOut fails the test unless the run's output holds every string.
func wantOut(t *testing.T, r result, what string, contains ...string) {
	t.Helper()
	for _, c := range contains {
		if !strings.Contains(r.all(), c) {
			t.Errorf("%s: output does not contain %q:\n%s", what, c, r.all())
		}
	}
}
