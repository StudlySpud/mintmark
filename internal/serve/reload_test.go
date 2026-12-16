package serve_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// Milestone 5 phase 3: the minter reloads its configuration and trust files every 30 seconds
// and on SIGHUP, all or nothing, keeping the last valid state (F30, spec User Story 3).

const oneSecret = `{"host":"app-host-01","service":"myapp","secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`

// hupWait bounds how long a SIGHUP's check may take to show in the log: well under the 30 s
// timer, so a test that waits this long proves the signal, not the timer, did it.
const hupWait = 10 * time.Second

// recipientsOf mints one file and returns its sorted age recipients.
func recipientsOf(t *testing.T, m *testkit.Minter, tok string) []string {
	t.Helper()
	out := mintOK(t, m, tok, oneSecret)
	p, err := sopsfile.Parse(out.Files[0].Path, []byte(out.Files[0].File))
	if err != nil {
		t.Fatalf("minted file does not parse: %v", err)
	}
	return p.RecipientSet
}

func sorted(s ...string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}

// infoShown reports whether the minter's log shows info lines now. Audit events show at any
// level, so it uses token_store_readable, an info line it can call up: the token store is
// made unreadable for one request (token_store_unreadable, warn), then restored for the next.
func infoShown(t *testing.T, f *fixture, m *testkit.Minter) bool {
	t.Helper()
	p := filepath.Join(f.data, "tokens.json")
	orig := mustRead(t, p)
	n := len(m.LogLinesOf("token_store_unreadable"))
	if err := os.WriteFile(p, []byte("not a token store\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.Mint(aToken, []byte(oneSecret))
	m.WaitLog("token_store_unreadable", n, hupWait)
	r := len(m.LogLinesOf("token_store_readable"))
	if err := os.WriteFile(p, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	m.Mint(aToken, []byte(oneSecret))
	time.Sleep(300 * time.Millisecond) // the line, if any, follows the response
	return len(m.LogLinesOf("token_store_readable")) > r
}

// hup sends SIGHUP and waits for one more event than the log held before.
func hup(t *testing.T, m *testkit.Minter, event string) map[string]any {
	t.Helper()
	n := len(m.LogLinesOf(event))
	m.Signal(syscall.SIGHUP)
	return m.WaitLog(event, n, hupWait)
}

// policySerial reads the serial line of the fixture's policy.
func policySerial(t *testing.T, f *fixture) uint64 {
	t.Helper()
	for _, l := range strings.Split(string(f.repo.ReadFile(".mintmark/policy.yaml")), "\n") {
		if v, ok := strings.CutPrefix(l, "serial:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatal("the policy has no serial")
	return 0
}

func fileSHA(t *testing.T, p string) string {
	t.Helper()
	sum := sha256.Sum256(mustRead(t, p))
	return hex.EncodeToString(sum[:])
}

// deployNewRecipient re-keys app-host-01's rule to add a recipient, stamps and signs the
// policy as mintmark sign does, and returns the new recipient.
func deployNewRecipient(t *testing.T, f *fixture) string {
	t.Helper()
	_, extra := testkit.NewAgeKey(t, true)
	f.repo.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{f.host, f.opAge, extra}})
	f.repo.StampPolicy()
	f.sign()
	return extra
}

// TestReload_US3_AC1_NewSignedPolicyApplied: a newly signed policy and .sops.yaml with a higher
// serial load without a restart, config_reload names the new serial, hashes and signers, and
// the next mint uses the new recipients (F30, F82, F86).
func TestReload_US3_AC1_NewSignedPolicyApplied(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent", nil)
	m := f.start()
	if got := recipientsOf(t, m, tok); !slices.Equal(got, sorted(f.host, f.opAge)) {
		t.Fatalf("recipients before: %v", got)
	}
	extra := deployNewRecipient(t, f)
	ev := hup(t, m, "config_reload")
	pol, sops := f.repo.Path(".mintmark/policy.yaml"), f.repo.Path(".sops.yaml")
	if ev["outcome"] != "applied" || ev["serial"] != float64(policySerial(t, f)) ||
		ev["policy_sha256"] != fileSHA(t, pol) || ev["sops_config_sha256"] != fileSHA(t, sops) ||
		asString(ev["policy_signer"]) == "" || asString(ev["sops_config_signer"]) == "" {
		t.Fatalf("config_reload: %v", ev)
	}
	for _, p := range []string{pol, pol + ".sig", sops, sops + ".sig"} {
		if !strings.Contains(asString(ev["files"]), p) {
			t.Errorf("config_reload files %v do not name %s", ev["files"], p)
		}
	}
	if got := recipientsOf(t, m, tok); !slices.Equal(got, sorted(f.host, f.opAge, extra)) {
		t.Fatalf("recipients after the reload: %v, want the new set", got)
	}
	if len(m.LogLinesOf("policy_rejected")) != 0 || len(m.LogLinesOf("ready")) != 1 {
		t.Errorf("unexpected log lines:\n%s", m.Output())
	}
}

// TestReload_US3_AC2_RejectedPolicyKeepsLast: a policy or .sops.yaml that fails any check of
// milestone 4's load is refused: policy_rejected names the cause and the hashes on disk, and
// mints continue with the last valid pair (F30, N19, N12).
func TestReload_US3_AC2_RejectedPolicyKeepsLast(t *testing.T) {
	cases := []struct {
		name   string
		deploy func(t *testing.T, f *fixture)
		want   string
	}{
		{"unsigned", func(t *testing.T, f *fixture) {
			deployNewRecipient(t, f)
			os.Remove(f.repo.Path(".mintmark/policy.yaml.sig"))
		}, "has no signature"},
		{"signed by another key", func(t *testing.T, f *fixture) {
			deployNewRecipient(t, f)
			testkit.SignFile(t, f.repo, ".mintmark/policy.yaml", testkit.NewOperatorKey(t).Signer(), testkit.NSPolicy)
		}, "policy.yaml.sig is not a valid operator signature"},
		{"edited after signing", func(t *testing.T, f *fixture) {
			deployNewRecipient(t, f)
			f.repo.WriteFile(".mintmark/policy.yaml", append(f.repo.ReadFile(".mintmark/policy.yaml"), "# edited\n"...))
		}, "policy.yaml.sig is not a valid operator signature"},
		{"lower serial", func(t *testing.T, f *fixture) {
			n := policySerial(t, f)
			pol := strings.Replace(string(f.repo.ReadFile(".mintmark/policy.yaml")), "serial: "+strconv.FormatUint(n, 10),
				"serial: "+strconv.FormatUint(n-1, 10), 1)
			f.repo.WriteFile(".mintmark/policy.yaml", []byte(pol))
			f.sign()
		}, "serial"},
		{".sops.yaml not the policy's", func(t *testing.T, f *fixture) {
			f.repo.WriteFile(".sops.yaml", append(f.repo.ReadFile(".sops.yaml"), "# changed\n"...))
			f.sign()
		}, "does not match the policy's sops_config_sha256"},
		{"fails policy check", func(t *testing.T, f *fixture) {
			_, other := testkit.NewAgeKey(t, true)
			pol := strings.Replace(string(f.repo.ReadFile(".mintmark/policy.yaml")), "  - "+f.opAge, "  - "+other, 1)
			f.repo.WriteFile(".mintmark/policy.yaml", []byte(pol))
			f.repo.StampPolicy()
			f.sign()
		}, "fails policy check"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.repo.StampPolicy() // serial 2, so a lower one exists
			f.sign()
			tok := f.storeToken("agent", nil)
			m := f.start()
			before := recipientsOf(t, m, tok)
			keptSerial, keptSHA := policySerial(t, f), fileSHA(t, f.repo.Path(".mintmark/policy.yaml"))
			keptSops := fileSHA(t, f.repo.Path(".sops.yaml"))
			c.deploy(t, f)
			ev := hup(t, m, "policy_rejected")
			if !strings.Contains(asString(ev["reasons"]), c.want) || ev["kept"] != "the policy and .sops.yaml in force" ||
				ev["sops_config_sha256"] != fileSHA(t, f.repo.Path(".sops.yaml")) {
				t.Fatalf("policy_rejected naming %q: %v", c.want, ev)
			}
			// Which policy stays in force, for the operator mid-incident (phase 3 review L2).
			if ev["kept_serial"] != float64(keptSerial) || ev["kept_policy_sha256"] != keptSHA || ev["kept_sops_config_sha256"] != keptSops {
				t.Errorf("policy_rejected does not name the kept trust (serial %d, %s, %s): %v", keptSerial, keptSHA, keptSops, ev)
			}
			if h, _ := ev["policy_sha256"].(string); len(h) != 64 {
				t.Errorf("policy_sha256 %v is not the rejected file's hash", ev["policy_sha256"])
			}
			if got := recipientsOf(t, m, tok); !slices.Equal(got, before) {
				t.Fatalf("recipients after the rejection: %v, want the last valid %v", got, before)
			}
			for _, l := range m.LogLinesOf("config_reload") {
				t.Errorf("a refused trust logged config_reload: %v", l)
			}
		})
	}
}

// TestReload_US3_AC3_ConfigApplied: log.level, limits and trusted_proxies change without a
// restart. The level shows at once: at warn, an info line is no longer logged; audit events
// still are (phase 4 review L3).
func TestReload_US3_AC3_ConfigApplied(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent", nil)
	m := f.start()
	if !infoShown(t, f, m) {
		t.Fatal("no info lines at the default level")
	}
	m.WriteConfig(f.config + "trusted_proxies: [10.0.0.0/8]\nlimits:\n  global_per_minute: 7\nlog:\n  level: warn\n")
	ev := hup(t, m, "config_reload")
	if ev["outcome"] != "applied" || !strings.Contains(asString(ev["files"]), "mintmark.yaml") {
		t.Fatalf("config_reload: %v", ev)
	}
	if infoShown(t, f, m) {
		t.Fatal("an info line was logged at log level warn")
	}
	n := len(m.LogLinesOf("mint"))
	mintOK(t, m, tok, oneSecret)
	m.WaitLog("mint", n, hupWait) // an audit event, shown at warn too
	m.WriteConfig(f.config + "log:\n  level: info\n")
	hup(t, m, "config_reload")
	if !infoShown(t, f, m) {
		t.Fatalf("back at info, no info line:\n%s", m.Output())
	}
}

// TestReload_US3_AC3_InvalidConfigKept: a configuration that fails validation is refused whole:
// config_reload says refused with the parser's reason, and the configuration in force (here
// its log level) stays.
func TestReload_US3_AC3_InvalidConfigKept(t *testing.T) {
	f := newFixture(t)
	f.storeToken("agent", nil)
	m := f.start()
	// Valid level, invalid limit: none of it applies, not even the level.
	m.WriteConfig(f.config + "log:\n  level: warn\nlimits:\n  global_per_minute: 0\n")
	ev := hup(t, m, "config_reload")
	if ev["outcome"] != "refused" || !strings.Contains(asString(ev["reason"]), "limits.global_per_minute") {
		t.Fatalf("config_reload: %v", ev)
	}
	if !infoShown(t, f, m) {
		t.Fatal("the refused configuration's log level applied")
	}
}

// TestReload_FR010_FixedFieldNeedsRestart: a change to a setting a running minter cannot change
// keeps the whole configuration in force, even the parts that could change, and says which
// setting needs a restart, turning tls on included.
func TestReload_FR010_FixedFieldNeedsRestart(t *testing.T) {
	key, _ := testkit.NewSigningKey(t)
	cases := []struct{ field, from, to string }{
		{"name", "name: mint-01\n", "name: mint-02\n"},
		{"repository", "repository: " + testkit.TestRepository + "\n", "repository: acme/other\n"},
		{"listen", "listen: \"{{listen}}\"\n", "listen: \"127.0.0.1:1\"\n"},
		{"signing_key_file", "", "signing_key_file: " + key + "\n"},
		{"tls", "", "tls:\n  cert_file: /config/tls.crt\n  key_file: /config/tls.key\n"},
	}
	for _, c := range cases {
		t.Run(c.field, func(t *testing.T) {
			f := newFixture(t)
			tok := f.storeToken("agent", nil)
			m := f.start()
			cfg := f.config + "log:\n  level: warn\n"
			if c.from == "" {
				cfg += c.to
			} else {
				cfg = strings.Replace(cfg, c.from, c.to, 1)
			}
			m.WriteConfig(cfg)
			ev := hup(t, m, "config_reload")
			if ev["outcome"] != "needs_restart" || asString(ev["fields"]) != asString([]any{c.field}) {
				t.Fatalf("config_reload: %v", ev)
			}
			mintOK(t, m, tok, oneSecret)
			if !infoShown(t, f, m) {
				t.Errorf("part of the refused configuration applied: the log level is warn")
			}
			if r := m.Do("GET", "/v1/signing-key", "", "", nil); !strings.Contains(string(r.Body), `"name":"mint-01"`) {
				t.Errorf("signing-key after the refused change: %s", r.Body)
			}
		})
	}
}

// TestReload_US3_AC5_OperatorKeyMakesReady: a minter with no operator key is not ready; adding
// one with mintmark operator-key add while it runs makes it ready at the next timed check, with
// no restart and no signal (6.3, 8.1). It waits for the 30-second timer.
func TestReload_US3_AC5_OperatorKeyMakesReady(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the 30-second reload timer")
	}
	f := newFixture(t)
	os.Remove(filepath.Join(f.data, "operator_signers"))
	tok := f.storeToken("agent", nil)
	m := f.start()
	if len(m.LogLinesOf("not_ready")) != 1 {
		t.Fatalf("not not ready:\n%s", m.Output())
	}
	if r := m.Mint(tok, []byte(oneSecret)); r.Status != 503 {
		t.Fatalf("mint while not ready: %d", r.Status)
	}
	if res := testkit.Run(t, f.data, "operator-key", "add", "--data-dir", f.data, f.op.PublicKey); res.Code != 0 {
		t.Fatalf("operator-key add: exit %d\n%s", res.Code, res.Stderr)
	}
	ready := m.WaitLog("ready", 0, 40*time.Second)
	if ready["serial"] != float64(policySerial(t, f)) {
		t.Errorf("ready: %v", ready)
	}
	if ev := m.LogLinesOf("config_reload"); len(ev) != 1 || !strings.Contains(asString(ev[0]["files"]), "operator_signers") {
		t.Errorf("config_reload: %v", ev)
	}
	mintOK(t, m, tok, oneSecret)
}

// TestReload_US3_AC7_SIGHUPImmediate: SIGHUP checks at once, well before the timer, and the
// minter keeps running (Go's default would end it).
func TestReload_US3_AC7_SIGHUPImmediate(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent", nil)
	m := f.start()
	started := time.Now()
	extra := deployNewRecipient(t, f)
	hup(t, m, "config_reload")
	if d := time.Since(started); d > 25*time.Second {
		t.Fatalf("took %s: the timer, not SIGHUP, may have done it", d)
	}
	if got := recipientsOf(t, m, tok); !slices.Contains(got, extra) {
		t.Fatalf("recipients: %v", got)
	}
}

// TestReload_FR012_UnchangedPassSilent: a check that finds nothing changed logs nothing, and a
// failing file is logged once however often it is checked, until its content changes.
func TestReload_FR012_UnchangedPassSilent(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	// mark changes the configuration and waits for its config_reload. Checks run one at a time,
	// in order, and signals sent close together may merge into one check, so the count is taken
	// before the change: whichever check sees it, the line is new.
	mark := func(level string) {
		t.Helper()
		n := len(m.LogLinesOf("config_reload"))
		m.WriteConfig(f.config + "log:\n  level: " + level + "\n")
		m.Signal(syscall.SIGHUP)
		m.WaitLog("config_reload", n, hupWait)
	}
	n := len(m.LogLines())
	m.Signal(syscall.SIGHUP)
	m.Signal(syscall.SIGHUP)
	mark("info")
	if got := m.LogLines()[n:]; len(got) != 1 || got[0]["event"] != "config_reload" {
		t.Fatalf("unchanged checks logged: %v", got)
	}

	f.repo.WriteFile(".mintmark/policy.yaml", append(f.repo.ReadFile(".mintmark/policy.yaml"), "# edited\n"...))
	hup(t, m, "policy_rejected")
	m.Signal(syscall.SIGHUP)
	m.Signal(syscall.SIGHUP)
	mark("debug")
	if n := len(m.LogLinesOf("policy_rejected")); n != 1 {
		t.Fatalf("the same failing policy was logged %d times, want once:\n%s", n, m.Output())
	}
	// New content, still failing: logged again.
	n = len(m.LogLinesOf("policy_rejected"))
	f.repo.WriteFile(".mintmark/policy.yaml", append(f.repo.ReadFile(".mintmark/policy.yaml"), "# edited again\n"...))
	m.Signal(syscall.SIGHUP)
	m.WaitLog("policy_rejected", n, hupWait)
}

// TestReload_H1_WithdrawnKeyDropsPolicy: phase 3 review H1 (the operator, 2026-12-14). When the
// operator keys no longer trust the key that signed the policy in force, the running minter
// drops it and is not ready, as a restart would leave it, until a set signed by a trusted key
// loads (FR-009, F41).
func TestReload_H1_WithdrawnKeyDropsPolicy(t *testing.T) {
	cases := []struct {
		name     string
		before   func(t *testing.T, f *fixture) // before the minter starts
		withdraw func(t *testing.T, f *fixture)
		want     string
	}{
		{"key removed", nil, func(t *testing.T, f *fixture) {
			f.trustOperator(testkit.NewOperatorKey(t).PublicKey)
		}, "is no longer trusted"},
		{"key file emptied", nil, func(t *testing.T, f *fixture) {
			if err := os.WriteFile(filepath.Join(f.data, "operator_signers"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "is no longer trusted"},
		{"key file deleted", nil, func(t *testing.T, f *fixture) {
			os.Remove(filepath.Join(f.data, "operator_signers"))
		}, "is no longer trusted"},
		{"key file broken", nil, func(t *testing.T, f *fixture) {
			if err := os.WriteFile(filepath.Join(f.data, "operator_signers"), []byte("not a key line\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "operator_signers"},
		{"valid-before passed", func(t *testing.T, f *fixture) {
			until := time.Now().UTC().Add(4 * time.Second).Format("20060102150405Z")
			line := strings.Replace(testkit.OperatorSigner(f.op.PublicKey), "operator ", `operator valid-before="`+until+`",`, 1)
			if err := os.WriteFile(filepath.Join(f.data, "operator_signers"), []byte(line+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, func(t *testing.T, f *fixture) { time.Sleep(6 * time.Second) }, "is no longer trusted"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			tok := f.storeToken("agent", nil)
			if c.before != nil {
				c.before(t, f)
			}
			m := f.start()
			mintOK(t, m, tok, oneSecret)
			c.withdraw(t, f)
			ev := hup(t, m, "not_ready")
			if !strings.Contains(asString(ev["reasons"]), c.want) {
				t.Fatalf("not_ready naming %q: %v", c.want, ev)
			}
			if r := m.Mint(tok, []byte(oneSecret)); r.Status != 503 || !strings.Contains(string(r.Body), `"error":"not_ready"`) {
				t.Fatalf("mint after the key was withdrawn: %d %s, want 503 not_ready", r.Status, r.Body)
			}
			for _, l := range m.LogLinesOf("policy_rejected") {
				if l["kept"] != "none: the minter stays not ready" {
					t.Errorf("policy_rejected claims a policy was kept: %v", l)
				}
			}
			// Trusting the key again (with no dates) brings the policy back at the next check.
			n := len(m.LogLinesOf("ready"))
			f.trustOperator(f.op.PublicKey)
			m.Signal(syscall.SIGHUP)
			m.WaitLog("ready", n, hupWait)
			mintOK(t, m, tok, oneSecret)
		})
	}
}

// TestReload_H1_ReplaceKeyOrderStaysReady: the operator guide's order for replacing a key (add
// the new key, re-sign with it, then remove the old) never leaves the minter not ready, whether
// a check sees each step or all of them at once.
func TestReload_H1_ReplaceKeyOrderStaysReady(t *testing.T) {
	for _, together := range []bool{false, true} {
		t.Run(map[bool]string{false: "step by step", true: "in one check"}[together], func(t *testing.T) {
			f := newFixture(t)
			tok := f.storeToken("agent", nil)
			m := f.start()
			step := func() {
				if !together {
					hup(t, m, "config_reload")
				}
			}
			newKey := testkit.NewOperatorKey(t)
			f.trustOperator(f.op.PublicKey, newKey.PublicKey)
			step()
			f.repo.StampPolicy()
			testkit.SignFile(t, f.repo, ".mintmark/policy.yaml", newKey.Signer(), testkit.NSPolicy)
			testkit.SignFile(t, f.repo, ".sops.yaml", newKey.Signer(), testkit.NSSops)
			step()
			f.trustOperator(newKey.PublicKey)
			hup(t, m, "config_reload")
			mintOK(t, m, tok, oneSecret)
			if l := m.LogLinesOf("not_ready"); len(l) != 0 {
				t.Fatalf("went not ready while replacing the key: %v", l)
			}
		})
	}
}
