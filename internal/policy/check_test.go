package policy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/recipient"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// keys are throwaway age recipients for the check tests: three hosts, one operator, one classic.
type keys struct{ a, b, lab, op, classic string }

func newKeys(t *testing.T) keys {
	t.Helper()
	var k keys
	_, k.a = testkit.NewAgeKey(t, true)
	_, k.b = testkit.NewAgeKey(t, true)
	_, k.lab = testkit.NewAgeKey(t, true)
	_, k.op = testkit.NewAgeKey(t, true)
	_, k.classic = testkit.NewAgeKey(t, false)
	return k
}

// sopsYAML writes creation rules, one per pair of path_regex and comma-separated recipients.
func sopsYAML(rules ...string) string {
	var b strings.Builder
	b.WriteString("creation_rules:\n")
	for i := 0; i+1 < len(rules); i += 2 {
		fmt.Fprintf(&b, "  - path_regex: '%s'\n    age: '%s'\n", rules[i], rules[i+1])
	}
	return b.String()
}

// goodPolicy is section 6.2's example with real recipients: two sops_config hosts and one inline.
func goodPolicy(k keys, extra string) string {
	return "serial: 1\nsops_config_sha256: " + zeroHash + "\nrepository: acme/app\n" + `output:
  path_template: "hosts/{host}/secrets/{service}/{name}.env.sops"
sops_config_file: /repo/.sops.yaml
allow_classic_recipients: false
operator_recipients:
  - ` + k.op + `
` + extra + `hosts:
  app-host-01:
    recipients: sops_config
  app-host-02:
    recipients: sops_config
  lab-host:
    recipients:
      - ` + k.lab + `
      - ` + k.op + `
`
}

func goodSops(k keys) string {
	return sopsYAML(
		`^hosts/app-host-01/`, k.a+","+k.op,
		`^hosts/app-host-02/`, k.b+","+k.op,
		`^hosts/lab-host/`, k.lab+","+k.op,
	)
}

// check parses policy and .sops.yaml text and runs every check.
func check(t *testing.T, policyText, sopsText string) Findings {
	t.Helper()
	p, err := Parse([]byte(policyText))
	if err != nil {
		t.Fatalf("policy does not parse: %v", err)
	}
	rules, err := sopsrules.Load([]byte(sopsText))
	if err != nil {
		t.Fatalf(".sops.yaml does not load: %v", err)
	}
	t.Cleanup(func() { rules.Close() })
	return Check(p, rules)
}

// want asserts that exactly one finding of check n has the severity, and that its text holds
// every one of the given strings.
func want(t *testing.T, fs Findings, n int, severity string, contains ...string) Finding {
	t.Helper()
	var got []Finding
	for _, f := range fs {
		if f.Check == n {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("check %d: %d findings, want 1: %v", n, len(got), fs)
	}
	f := got[0]
	if f.Severity != severity {
		t.Errorf("check %d: severity %s, want %s: %s", n, f.Severity, severity, f)
	}
	for _, c := range contains {
		if !strings.Contains(f.String(), c) {
			t.Errorf("check %d: %q does not name %q", n, f, c)
		}
	}
	if f.Fix == "" {
		t.Errorf("check %d: finding says nothing about what to do (SC-007): %s", n, f)
	}
	return f
}

// TestCheck_F62_GoodPolicyPasses: US1 scenario 1's policy has no finding.
func TestCheck_F62_GoodPolicyPasses(t *testing.T) {
	k := newKeys(t)
	if fs := check(t, goodPolicy(k, ""), goodSops(k)); len(fs) != 0 {
		t.Fatalf("findings for a good policy: %v", fs)
	}
}

// TestCheck_F29_NativeAgeOnly: check 1, every recipient a native age recipient, inline, in a
// matched rule, or among operator_recipients.
func TestCheck_F29_NativeAgeOnly(t *testing.T) {
	k := newKeys(t)
	bad := "age1yubikey1qexamplepluginrecipientxxxxxxxxxx"
	p := strings.Replace(goodPolicy(k, ""), "      - "+k.lab+"\n", "      - "+k.lab+"\n      - "+bad+"\n", 1)
	fs := check(t, p, goodSops(k))
	want(t, fs, 1, SeverityError, "lab-host", recipient.Short(bad))
	if !fs.HasErrors() {
		t.Error("a plugin recipient must fail the policy")
	}

	p = strings.Replace(goodPolicy(k, ""), "  - "+k.op+"\n", "  - "+k.op+"\n  - not-a-recipient\n", 1)
	fs = check(t, p, goodSops(k))
	want(t, fs, 1, SeverityError, "operator_recipients", "not-a-recipient")
}

// TestCheck_F28_SopsConfigHostNeedsARule: check 2, a sops_config host whose sample path matches
// no rule fails, naming the host and the sample path.
func TestCheck_F28_SopsConfigHostNeedsARule(t *testing.T) {
	k := newKeys(t)
	s := sopsYAML(`^hosts/app-host-01/`, k.a+","+k.op, `^hosts/lab-host/`, k.lab+","+k.op)
	fs := check(t, goodPolicy(k, ""), s)
	want(t, fs, 2, SeverityError, "app-host-02", "hosts/app-host-02/secrets/sample/SAMPLE_NAME.env.sops")
}

// TestCheck_F28_InlineMustMatchSops: check 3, US1 scenario 6. An inline host's list must equal
// what .sops.yaml gives its sample path; one no rule matches fails too.
func TestCheck_F28_InlineMustMatchSops(t *testing.T) {
	k := newKeys(t)
	s := sopsYAML(`^hosts/app-host-01/`, k.a+","+k.op, `^hosts/app-host-02/`, k.b+","+k.op,
		`^hosts/lab-host/`, k.lab+","+k.op+","+k.b)
	fs := check(t, goodPolicy(k, ""), s)
	want(t, fs, 3, SeverityError, "lab-host", recipient.Short(k.b))

	s = sopsYAML(`^hosts/app-host-01/`, k.a+","+k.op, `^hosts/app-host-02/`, k.b+","+k.op)
	fs = check(t, goodPolicy(k, ""), s)
	want(t, fs, 3, SeverityError, "lab-host", "hosts/lab-host/secrets/sample/SAMPLE_NAME.env.sops")
}

// TestCheck_F66_ClassicRefused: check 4, US1 scenario 3. A classic recipient, even mixed with a
// post-quantum one, fails unless allow_classic_recipients is true.
func TestCheck_F66_ClassicRefused(t *testing.T) {
	k := newKeys(t)
	s := sopsYAML(`^hosts/app-host-01/`, k.a+","+k.op+","+k.classic, `^hosts/app-host-02/`, k.b+","+k.op,
		`^hosts/lab-host/`, k.lab+","+k.op)
	fs := check(t, goodPolicy(k, ""), s)
	want(t, fs, 4, SeverityError, "app-host-01", recipient.Short(k.classic), "allow_classic_recipients")

	p := strings.Replace(goodPolicy(k, ""), "allow_classic_recipients: false", "allow_classic_recipients: true", 1)
	if fs := check(t, p, s); len(fs) != 0 {
		t.Errorf("classic allowed, yet: %v", fs)
	}
}

// TestCheck_F68_OperatorRecipient: check 5, US1 scenario 4: an error by default, a warning under
// operator_recipient_check: warn, naming the host.
func TestCheck_F68_OperatorRecipient(t *testing.T) {
	k := newKeys(t)
	s := sopsYAML(`^hosts/app-host-01/`, k.a, `^hosts/app-host-02/`, k.b+","+k.op,
		`^hosts/lab-host/`, k.lab+","+k.op)
	fs := check(t, goodPolicy(k, ""), s)
	want(t, fs, 5, SeverityError, "app-host-01")

	fs = check(t, goodPolicy(k, "operator_recipient_check: warn\n"), s)
	want(t, fs, 5, SeverityWarning, "app-host-01")
	if fs.HasErrors() {
		t.Errorf("under warn, the policy must pass: %v", fs)
	}
}

// TestCheck_F68_NoOperatorRecipients: with operator_recipients empty, no host has one; the
// finding says so once rather than once per host.
func TestCheck_F68_NoOperatorRecipients(t *testing.T) {
	k := newKeys(t)
	p := strings.Replace(goodPolicy(k, ""), "operator_recipients:\n  - "+k.op+"\n", "", 1)
	fs := check(t, p, goodSops(k))
	want(t, fs, 5, SeverityError, "operator_recipients")
}

// TestCheck_F74_IdenticalRefused: check 6, US1 scenario 5: two hosts with identical recipients
// fail, naming both.
func TestCheck_F74_IdenticalRefused(t *testing.T) {
	k := newKeys(t)
	s := sopsYAML(`^hosts/app-host-0[12]/`, k.a+","+k.op, `^hosts/lab-host/`, k.lab+","+k.op)
	fs := check(t, goodPolicy(k, ""), s)
	want(t, fs, 6, SeverityError, "app-host-01", "app-host-02")
}

// TestCheck_F74_SharedWarned: check 7: a recipient other than an operator's on two hosts is a
// warning naming the hosts and the recipient; the operator's own on every host is not.
func TestCheck_F74_SharedWarned(t *testing.T) {
	k := newKeys(t)
	s := sopsYAML(`^hosts/app-host-01/`, k.a+","+k.op, `^hosts/app-host-02/`, k.b+","+k.op+","+k.a,
		`^hosts/lab-host/`, k.lab+","+k.op)
	fs := check(t, goodPolicy(k, ""), s)
	want(t, fs, 7, SeverityWarning, "app-host-01", "app-host-02", recipient.Short(k.a))
	if fs.HasErrors() {
		t.Errorf("a shared recipient is a warning only: %v", fs)
	}
}

// TestCheck_UnusedRuleWarned: check 8: a rule that matches no host's sample path is a warning
// naming its path_regex.
func TestCheck_UnusedRuleWarned(t *testing.T) {
	k := newKeys(t)
	s := goodSops(k) + "  - path_regex: '^shared/'\n    age: '" + k.op + "'\n"
	fs := check(t, goodPolicy(k, ""), s)
	want(t, fs, 8, SeverityWarning, "^shared/")
	if fs.HasErrors() {
		t.Errorf("an unused rule is a warning only: %v", fs)
	}
}

// TestCheck_UnanchoredRuleWarned: check 8: a rule that catches another host's paths, unanchored
// or anchored only in form (^.*), is a warning naming it (phase 6 review H1, re-review R2); an
// unanchored rule that catches nothing is still warned about.
func TestCheck_UnanchoredRuleWarned(t *testing.T) {
	k := newKeys(t)
	for _, re := range []string{`app-host-02/`, `^.*app-host-02/`} {
		s := sopsYAML(
			re, k.b+","+k.op,
			`^hosts/app-host-01/`, k.a+","+k.op,
			`^hosts/lab-host/`, k.lab+","+k.op,
		)
		fs := check(t, goodPolicy(k, ""), s)
		want(t, fs, 8, SeverityWarning, re, "host app-host-01's path", "hosts/app-host-01/secrets/app-host-02/")
		if fs.HasErrors() {
			t.Errorf("%s: a warning only: %v", re, fs)
		}
	}
	s := sopsYAML(
		`^hosts/app-host-01/`, k.a+","+k.op,
		`hosts/app-host-02/`, k.b+","+k.op,
		`^hosts/lab-host/`, k.lab+","+k.op,
	)
	want(t, check(t, goodPolicy(k, ""), s), 8, SeverityWarning, "hosts/app-host-02/", "not anchored")
	if fs := check(t, goodPolicy(k, ""), goodSops(k)); len(fs) != 0 {
		t.Errorf("anchored rules warned about: %v", fs)
	}
}

// TestPolicy_H1_HostOfDir: a path under a host's directory, at any depth, names the host.
func TestPolicy_H1_HostOfDir(t *testing.T) {
	p := &Policy{PathTemplate: "hosts/{host}/secrets/{service}/{name}.env.sops"}
	for path, want := range map[string]string{
		"hosts/app-host-01/secrets/myapp/MYAPP_X.env.sops":   "app-host-01",
		"hosts/app-host-01/secrets/x/app-host-02/X.env.sops": "app-host-01",
		"hosts/app-host-01/app-host-02/X.env.sops":           "app-host-01",
		"hosts/app-host-01/secrets/app-host-02/.env.sops":    "app-host-01",
		"hosts/app-host-01/hand/config.yaml":                 "app-host-01",
		"hosts/app-host-01":                                  "",
		"other/app-host-01/secrets/myapp/MYAPP_X.env.sops":   "",
		"hosts//secrets/myapp/MYAPP_X.env.sops":              "",
	} {
		if got, ok := p.HostOfDir(path); got != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", path, got, ok, want)
		}
	}
	q := &Policy{PathTemplate: "{service}/{host}/{name}.env.sops"}
	if got, ok := q.HostOfDir("myapp/app-host-01/X.env.sops"); !ok || got != "app-host-01" {
		t.Errorf("service before host: %q %v", got, ok)
	}
}

// TestCheck_SC007_EveryProblemInOneRun: a policy with several problems reports each of them, in
// check order, each with the check and what to do.
func TestCheck_SC007_EveryProblemInOneRun(t *testing.T) {
	k := newKeys(t)
	s := sopsYAML(`^hosts/app-host-01/`, k.a+","+k.classic, `^hosts/lab-host/`, k.lab+","+k.op+","+k.b,
		`^unused/`, k.op)
	fs := check(t, goodPolicy(k, ""), s)
	seen := map[int]bool{}
	last := 0
	for _, f := range fs {
		seen[f.Check] = true
		if f.Check < last {
			t.Errorf("findings out of check order: %v", fs)
		}
		last = f.Check
		if !strings.Contains(f.String(), fmt.Sprintf("check %d", f.Check)) {
			t.Errorf("finding does not name its check: %s", f)
		}
	}
	for _, n := range []int{2, 3, 4, 5, 8} {
		if !seen[n] {
			t.Errorf("check %d not reported: %v", n, fs)
		}
	}
}
