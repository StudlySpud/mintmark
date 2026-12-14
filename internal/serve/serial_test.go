package serve_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// record reads the data directory's serial record.
func (f *fixture) record(t *testing.T) (uint64, string) {
	t.Helper()
	var r struct {
		Serial       uint64 `json:"serial"`
		PolicySHA256 string `json:"policy_sha256"`
	}
	b := mustRead(t, filepath.Join(f.data, "policy-state.json"))
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(f.data, "policy-state.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("policy-state.json mode %v, want 0600", fi.Mode())
	}
	return r.Serial, r.PolicySHA256
}

// run starts the minter, checks whether it became ready, and stops it.
func (f *fixture) run(t *testing.T, wantReady bool, wantInLog ...string) *testkit.Minter {
	t.Helper()
	m := f.start()
	ready := len(logLines(t, m, "ready")) == 1
	if ready != wantReady {
		t.Fatalf("ready = %v, want %v:\n%s", ready, wantReady, m.Output())
	}
	for _, w := range wantInLog {
		if !strings.Contains(string(m.Output()), w) {
			t.Errorf("log lacks %q:\n%s", w, m.Output())
		}
	}
	m.Stop()
	return m
}

// TestServe_F86_SerialRecord: US5 scenarios 4 and 5, every row of data-model.md's Policy serial
// record table, across restarts.
func TestServe_F86_SerialRecord(t *testing.T) {
	f := newFixture(t)
	sha := func() string { return sha256Hex(f.repo.ReadFile(".mintmark/policy.yaml")) }

	// No record: accepted, policy_serial_first logged, record written.
	f.run(t, true, `"event":"policy_serial_first"`)
	s1, h1 := f.record(t)
	if s1 == 0 || h1 != sha() {
		t.Fatalf("record %d %s, want the policy's serial and hash %s", s1, h1, sha())
	}
	old := map[string][]byte{}
	for _, p := range []string{".mintmark/policy.yaml", ".mintmark/policy.yaml.sig"} {
		old[p] = f.repo.ReadFile(p)
	}

	// Equal serial, same hash: accepted, unchanged, no first-policy line.
	m := f.run(t, true)
	if len(logLines(t, m, "policy_serial_first")) != 0 {
		t.Error("policy_serial_first logged with a record present")
	}
	if s, h := f.record(t); s != s1 || h != h1 {
		t.Errorf("record changed to %d %s", s, h)
	}

	// Greater: accepted and written.
	f.repo.StampPolicy()
	f.sign()
	f.run(t, true)
	if s, h := f.record(t); s != s1+1 || h != sha() {
		t.Errorf("record %d %s, want %d %s", s, h, s1+1, sha())
	}

	// Lower: the older policy restored, validly signed: not ready, record unchanged.
	newer := f.repo.ReadFile(".mintmark/policy.yaml")
	newerSig := f.repo.ReadFile(".mintmark/policy.yaml.sig")
	for p, b := range old {
		f.repo.WriteFile(p, b)
	}
	f.run(t, false, "lower than", "an older policy may have been restored")
	if s, _ := f.record(t); s != s1+1 {
		t.Errorf("record %d after a refused policy, want %d", s, s1+1)
	}

	// Equal serial, other content: not ready.
	f.repo.WriteFile(".mintmark/policy.yaml", append(newer, "# same serial, other content\n"...))
	f.sign()
	f.run(t, false, "other content")

	// Back to the newer policy: ready again.
	f.repo.WriteFile(".mintmark/policy.yaml", newer)
	f.repo.WriteFile(".mintmark/policy.yaml.sig", newerSig)
	f.run(t, true)
}

// TestServe_F86_SerialRecordBroken: a record that is not exactly a serial and a hash leaves the
// minter not ready, and is never replaced as if there were none.
func TestServe_F86_SerialRecordBroken(t *testing.T) {
	for name, content := range map[string]string{
		"not JSON":      "serial: 3\n",
		"unknown field": `{"serial":3,"policy_sha256":"` + strings.Repeat("a", 64) + `","x":1}`,
		"missing hash":  `{"serial":3}`,
		"zero serial":   `{"serial":0,"policy_sha256":"` + strings.Repeat("a", 64) + `"}`,
		"bad hash":      `{"serial":3,"policy_sha256":"abc"}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			p := filepath.Join(f.data, "policy-state.json")
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			f.run(t, false, "is not a valid serial record")
			if string(mustRead(t, p)) != content {
				t.Error("the broken record was rewritten")
			}
		})
	}
}
