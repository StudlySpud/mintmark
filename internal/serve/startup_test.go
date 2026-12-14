package serve_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// aToken is a well-formed token no store holds.
const aToken = "mmk_tok_abcdefghijklmnopqrstuv_" + "0123456789012345678901234567890123456789012"

// TestServe_6_3_Fatal: US4 scenario 1. Each fatal startup problem of contract
// mintmark-config.md exits 1, naming the problem on stderr, and serves nothing.
func TestServe_6_3_Fatal(t *testing.T) {
	supplied := func(t *testing.T, f *fixture) string {
		key, _ := testkit.NewSigningKey(t)
		f.config += "signing_key_file: " + key + "\n"
		return key
	}
	cases := []struct {
		name  string
		setup func(t *testing.T, f *fixture)
		want  string
	}{
		{"config missing a key", func(t *testing.T, f *fixture) { f.config = "name: mint-01\nlisten: \"{{listen}}\"\n" }, "repository is missing"},
		{"unknown key", func(t *testing.T, f *fixture) { f.config += "colour: blue\n" }, "colour"},
		{"bad name", func(t *testing.T, f *fixture) {
			f.config = strings.Replace(f.config, "name: mint-01", "name: Mint_01", 1)
		}, "name"},
		{"tls present", func(t *testing.T, f *fixture) {
			f.config += "tls:\n  cert_file: /config/tls.crt\n  key_file: /config/tls.key\n"
		}, "native TLS arrives in milestone 5; use a reverse proxy"},
		{"supplied key group-readable", func(t *testing.T, f *fixture) {
			if err := os.Chmod(supplied(t, f), 0o640); err != nil {
				t.Fatal(err)
			}
		}, "readable by group or others (mode 0640)"},
		{"supplied key without .pub", func(t *testing.T, f *fixture) {
			if err := os.Remove(supplied(t, f) + ".pub"); err != nil {
				t.Fatal(err)
			}
		}, "the signing key's public key"},
		{"key with a passphrase", func(t *testing.T, f *fixture) {
			key := filepath.Join(t.TempDir(), "locked")
			out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "a passphrase", "-C", "", "-f", key).CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			f.config += "signing_key_file: " + key + "\n"
		}, "it must be an ed25519 key with no passphrase"},
		{"key in the wrong format", func(t *testing.T, f *fixture) {
			key := supplied(t, f)
			if err := os.WriteFile(key, []byte("not a private key\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "cannot sign unattended"},
		{".pub of another key", func(t *testing.T, f *fixture) {
			key := supplied(t, f)
			_, other := testkit.NewSigningKey(t)
			if err := os.WriteFile(key+".pub", []byte(other+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "with its own public key in"},
		{"generated key without its .pub", func(t *testing.T, f *fixture) {
			key, _ := testkit.NewSigningKey(t)
			copyFile(t, key, filepath.Join(f.data, "signing_key"), 0o600)
		}, "perhaps from an interrupted first start: remove"},
		{".pub without the generated key", func(t *testing.T, f *fixture) {
			key, _ := testkit.NewSigningKey(t)
			copyFile(t, key+".pub", filepath.Join(f.data, "signing_key.pub"), 0o644)
		}, "signing_key.pub exists without"},
		{"generated key group-readable", func(t *testing.T, f *fixture) {
			key, _ := testkit.NewSigningKey(t)
			copyFile(t, key, filepath.Join(f.data, "signing_key"), 0o604)
			copyFile(t, key+".pub", filepath.Join(f.data, "signing_key.pub"), 0o644)
		}, "readable by group or others"},
		{"data directory missing", func(t *testing.T, f *fixture) { f.data = filepath.Join(t.TempDir(), "absent") }, "the data directory"},
		{"data directory a file", func(t *testing.T, f *fixture) {
			f.data = filepath.Join(t.TempDir(), "file")
			if err := os.WriteFile(f.data, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "is not a directory"},
		{"data directory writable by others", func(t *testing.T, f *fixture) {
			if err := os.Chmod(f.data, 0o777); err != nil {
				t.Fatal(err)
			}
		}, "is writable by group or others (mode 0777): chmod go-w"},
		{"operator_signers writable by group", func(t *testing.T, f *fixture) {
			if err := os.Chmod(filepath.Join(f.data, "operator_signers"), 0o620); err != nil {
				t.Fatal(err)
			}
		}, "operator_signers is writable by group or others (mode 0620): chmod 600"},
		{"data directory not writable", func(t *testing.T, f *fixture) {
			if os.Getuid() == 0 {
				t.Skip("running as root, which writes to any directory: CI runs this as a normal user")
			}
			if err := os.Chmod(f.data, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(f.data, 0o700) })
		}, "is not writable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			c.setup(t, f)
			code, out := waitExit(t, f.opts())
			if code != 1 || !strings.Contains(out, c.want) {
				t.Errorf("exit %d, want 1 naming %q:\n%s", code, c.want, out)
			}
			if strings.Contains(out, `"event":"ready"`) || strings.Contains(out, `"event":"not_ready"`) {
				t.Errorf("got as far as loading trust:\n%s", out)
			}
		})
	}
}

// TestServe_6_3_AuditFileFatal: /etc/sops/audit.yaml present is fatal (6.3, section 10). The
// file is put there in a user and mount namespace of the test's own, so the test needs no root
// and the product no test hook.
func TestServe_6_3_AuditFileFatal(t *testing.T) {
	bin := testkit.Binary(t)
	if out, err := exec.Command("unshare", "--user", "--map-root-user", "--mount", "true").CombinedOutput(); err != nil {
		mustRunInCI(t, fmt.Sprintf("user namespaces are not available here (%v: %s)", err, out))
	}
	cmd := exec.Command("unshare", "--user", "--map-root-user", "--mount", "sh", "-c",
		`mount -t tmpfs tmpfs /etc && mkdir /etc/sops && : > /etc/sops/audit.yaml && exec "$0" serve --config /nonexistent/mintmark.yaml`, bin)
	out, err := cmd.CombinedOutput()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 1 || !strings.Contains(string(out), "/etc/sops/audit.yaml exists") {
		t.Errorf("%v:\n%s", err, out)
	}
	testkit.CheckNoLeak(t, out)
}

// TestServe_6_3_NotReady: US4 scenario 2, FR-003. Each not-ready cause leaves the process up:
// it answers /v1/signing-key, mint with a valid token answers 503, and the not_ready log line names the cause.
func TestServe_6_3_NotReady(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, f *fixture)
		want  string
	}{
		{"no operator key", func(t *testing.T, f *fixture) { os.Remove(filepath.Join(f.data, "operator_signers")) }, "no operator key is trusted"},
		{"policy missing", func(t *testing.T, f *fixture) { os.Remove(f.repo.Path(".mintmark/policy.yaml")) }, "cannot read"},
		{"policy unsigned", func(t *testing.T, f *fixture) { os.Remove(f.repo.Path(".mintmark/policy.yaml.sig")) }, "has no signature"},
		{"policy signed by another key", func(t *testing.T, f *fixture) {
			testkit.SignFile(t, f.repo, ".mintmark/policy.yaml", testkit.NewOperatorKey(t).Signer(), testkit.NSPolicy)
		}, "policy.yaml.sig is not a valid operator signature"},
		{"policy signed in another namespace", func(t *testing.T, f *fixture) {
			testkit.SignFile(t, f.repo, ".mintmark/policy.yaml", f.op.Signer(), testkit.NSSops)
		}, "policy.yaml.sig is not a valid operator signature"},
		{"policy edited after signing", func(t *testing.T, f *fixture) {
			f.repo.WriteFile(".mintmark/policy.yaml", append(f.repo.ReadFile(".mintmark/policy.yaml"), "# edited\n"...))
		}, "policy.yaml.sig is not a valid operator signature"},
		{".sops.yaml unsigned", func(t *testing.T, f *fixture) { os.Remove(f.repo.Path(".sops.yaml.sig")) }, ".sops.yaml has no signature"},
		{"fails policy check", func(t *testing.T, f *fixture) {
			_, other := testkit.NewAgeKey(t, true)
			// The only operator recipient replaced by one no host has: check 5 fails.
			lines := strings.Split(string(f.repo.ReadFile(".mintmark/policy.yaml")), "\n")
			for i, l := range lines {
				if l == "operator_recipients:" {
					lines[i+1] = "  - " + other
				}
			}
			f.repo.WriteFile(".mintmark/policy.yaml", []byte(strings.Join(lines, "\n")))
			f.sign()
		}, "fails policy check"},
		{".sops.yaml not the policy's", func(t *testing.T, f *fixture) {
			f.repo.WriteFile(".sops.yaml", append(f.repo.ReadFile(".sops.yaml"), "# changed\n"...))
			f.sign()
		}, "does not match the policy's sops_config_sha256"},
		{"another --sops-config file", func(t *testing.T, f *fixture) {
			other := filepath.Join(t.TempDir(), "sops.yaml")
			copyFile(t, f.repo.Path(".sops.yaml"), other, 0o644)
			if err := os.WriteFile(other, append(f.repo.ReadFile(".sops.yaml"), "# another file\n"...), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(other+".sig", f.op.Signer()(t, mustRead(t, other), testkit.NSSops), 0o644); err != nil {
				t.Fatal(err)
			}
			f.sopsConfig = other
		}, "does not match the policy's sops_config_sha256"},
		{"another repository", func(t *testing.T, f *fixture) {
			f.config = strings.Replace(f.config, "repository: "+testkit.TestRepository, "repository: acme/other", 1)
		}, "the policy is for repository " + testkit.TestRepository + ", not acme/other"},
		{"the minter's own key is an operator key", func(t *testing.T, f *fixture) {
			key, pub := testkit.NewSigningKey(t)
			f.config += "signing_key_file: " + key + "\n"
			f.trustOperator(f.op.PublicKey, pub)
		}, "invariant 7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			tok := f.storeToken("agent", nil)
			c.setup(t, f)
			m := f.start()
			nr := logLines(t, m, "not_ready")
			if len(nr) != 1 || !strings.Contains(asString(nr[0]["reasons"]), c.want) || nr[0]["action"] != "fix each reason; the minter checks its files again every 30 seconds, and at once on SIGHUP" {
				t.Fatalf("not_ready naming %q, got:\n%s", c.want, m.Output())
			}
			if len(logLines(t, m, "ready")) != 0 {
				t.Error("logged ready too")
			}
			if r := m.Mint(tok, []byte(`{}`)); r.Status != 503 || !strings.Contains(string(r.Body), `"error":"not_ready"`) {
				t.Errorf("mint: %d %s, want 503 not_ready", r.Status, r.Body)
			}
			// Authentication comes first: an unknown token learns nothing of the minter's state.
			if r := m.Mint(aToken, []byte(`{}`)); r.Status != 401 {
				t.Errorf("mint with an unknown token: %d %s, want 401", r.Status, r.Body)
			}
			if r := m.Do("GET", "/v1/signing-key", "", "", nil); r.Status != 200 {
				t.Errorf("signing-key: %d, want 200 while not ready", r.Status)
			}
			if code := m.Stop(); code != 0 {
				t.Errorf("stopped with %d, want 0", code)
			}
			if _, err := os.Stat(filepath.Join(f.data, "policy-state.json")); err == nil {
				t.Error("a serial record was written for a policy that was not loaded")
			}
		})
	}
}

// TestServe_OneMinterPerDataDir: a second minter on a data directory in use exits 1 naming it,
// before generating a key or touching the serial record (Phase 4 review L3).
func TestServe_OneMinterPerDataDir(t *testing.T) {
	f := newFixture(t)
	first := f.start()
	before := mustRead(t, filepath.Join(f.data, "policy-state.json"))
	code, out := waitExit(t, f.opts())
	if code != 1 || !strings.Contains(out, "another minter is using the data directory") {
		t.Errorf("second minter: exit %d\n%s", code, out)
	}
	if string(mustRead(t, filepath.Join(f.data, "policy-state.json"))) != string(before) {
		t.Error("the second minter changed the serial record")
	}
	first.Stop()
	f.start() // free again once the first has stopped
}

// TestServe_Ready: the fixture's minter is ready, says so with the policy's serial, hash and
// signers, and a mint without a token is 401.
func TestServe_Ready(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	rs := logLines(t, m, "ready")
	if len(rs) != 1 || rs[0]["policy_signer"] != "operator" || rs[0]["serial"] == nil || rs[0]["policy_sha256"] == nil {
		t.Fatalf("ready: %v\n%s", rs, m.Output())
	}
	r := m.Mint("", []byte(`{}`))
	if r.Status != 401 || r.Header.Get("WWW-Authenticate") != "Bearer" || !strings.Contains(string(r.Body), `"error":"unauthorized"`) {
		t.Errorf("mint without a token: %d %v %s", r.Status, r.Header, r.Body)
	}
	start := time.Now()
	if code := m.Stop(); code != 0 || time.Since(start) > 12*time.Second {
		t.Errorf("stop: exit %d after %s", code, time.Since(start))
	}
	if len(logLines(t, m, "shutdown")) != 1 {
		t.Errorf("no shutdown line:\n%s", m.Output())
	}
}

// mustRunInCI skips a security test that cannot run here, except in CI, where skipping would
// let the promise it checks go unchecked: there it fails.
func mustRunInCI(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		t.Fatalf("cannot run in CI, where it must: %s", why)
	}
	t.Skip(why)
}

func copyFile(t *testing.T, from, to string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(to, mustRead(t, from), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(to, mode); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func asString(v any) string {
	switch x := v.(type) {
	case []any:
		var s []string
		for _, e := range x {
			s = append(s, asString(e))
		}
		return strings.Join(s, "\n")
	case string:
		return x
	}
	return ""
}
