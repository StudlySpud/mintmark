package testkit

import (
	"testing"
	"time"
)

// fakeTB records failures instead of failing, so the leak check itself can be tested.
type fakeTB struct {
	testing.TB
	failed bool
	msgs   []string
}

func (f *fakeTB) Helper() {}
func (f *fakeTB) Errorf(format string, args ...any) {
	f.failed = true
	f.msgs = append(f.msgs, format)
}

// TestRegisterValue_CheckNoLeakFindsIt: a value registered as generated (not a Canary) is found
// by CheckNoLeak anywhere in output, and output without it passes (research R13).
func TestRegisterValue_CheckNoLeakFindsIt(t *testing.T) {
	v := "Zm9vYmFyYmF6cXV4cXV1eHh5enp5MTIzNDU2Nzg5MA=="
	RegisterValue(v)
	f := &fakeTB{TB: t}
	CheckNoLeak(f, []byte("ok"), []byte(`{"detail":"x"} `+v+"\n"))
	if !f.failed {
		t.Fatal("a registered value in output was not reported")
	}
	f = &fakeTB{TB: t}
	CheckNoLeak(f, []byte("nothing here"))
	if f.failed {
		t.Fatal("clean output was reported as a leak")
	}
}

// TestRegisterValue_TooShortRefused: a value too short to scan for reliably is refused, so a
// test cannot believe it is checking something it is not.
func TestRegisterValue_TooShortRefused(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("RegisterValue accepted a 3-character value")
		}
	}()
	RegisterValue("abc")
}

// TestDecryptValues_RegistersEveryValue: decrypting a minted-style file returns its one
// name and value and registers the value for CheckNoLeak.
func TestDecryptValues_RegistersEveryValue(t *testing.T) {
	RequireTools(t)
	r := NewRepo(t)
	key, rcp := NewAgeKey(t, true)
	path := "hosts/app-host-01/secrets/myapp/MYAPP_X.env.sops"
	r.WriteSopsYAML(Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{rcp}})
	v := Canary("dv")
	Encrypt(t, r, path, "MYAPP_X", v)

	got := DecryptValues(t, r.ReadFile(path), key)
	if len(got) != 1 || got["MYAPP_X"] != v {
		t.Fatalf("DecryptValues = %v, want MYAPP_X=%s", got, v)
	}
	if !isRegistered(v) {
		t.Fatal("the decrypted value was not registered for leak checks")
	}
}

// TestRunServe_ExitCodeAndOutput: RunServe starts the built binary with serve's flags, and Wait
// returns its exit code with its output kept. Until serve exists (milestone 4, Phase 4) the
// command is refused, which exercises the same plumbing; StartServe's wait for HTTP is covered
// by the serve tests from Phase 4 on.
func TestRunServe_ExitCodeAndOutput(t *testing.T) {
	m := RunServe(t, ServeOptions{Config: "name: mint-01\nlisten: \"{{listen}}\"\n", DataDir: t.TempDir()})
	code := m.Wait(10 * time.Second)
	if code == 0 {
		t.Fatalf("serve exited 0 before it exists:\n%s", m.Output())
	}
	if len(m.Output()) == 0 {
		t.Fatal("no output kept")
	}
	if m.Stop() != code {
		t.Fatal("Stop after exit changed the code")
	}
}
