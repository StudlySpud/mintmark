package testkit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeTB records failures instead of failing, so the leak check itself can be tested.
type fakeTB struct {
	testing.TB
	failed  bool
	fmtMsgs bool // keep formatted messages (else only the format, as before)
	msgs    []string
}

func (f *fakeTB) Helper() {}
func (f *fakeTB) Errorf(format string, args ...any) {
	f.failed = true
	if f.fmtMsgs {
		f.msgs = append(f.msgs, fmt.Sprintf(format, args...))
		return
	}
	f.msgs = append(f.msgs, format)
}

// TestRegisterValue_CheckNoLeakFindsIt: a value registered as generated (not a Canary) is found
// by CheckNoLeak anywhere in output, and output without it passes (research R13).
func TestRegisterValue_CheckNoLeakFindsIt(t *testing.T) {
	v := "Zm9vYmFyYmF6cXV4cXV1eHh5enp5MTIzNDU2Nzg5MA=="
	RegisterValue(t, v)
	f := &fakeTB{TB: t, fmtMsgs: true}
	CheckNoLeak(f, []byte("ok"), []byte(`{"detail":"x"} `+v+"\n"))
	if !f.failed {
		t.Fatal("a registered value in output was not reported")
	}
	for _, m := range f.msgs {
		if strings.Contains(m, v) {
			t.Errorf("the leak report prints the value it caught: %s", m)
		}
		if !strings.Contains(m, "[REDACTED]") || !strings.Contains(m, "output 1 at byte 15") {
			t.Errorf("the leak report does not say where, redacted: %s", m)
		}
	}
	f = &fakeTB{TB: t}
	CheckNoLeak(f, []byte("nothing here"))
	if f.failed {
		t.Fatal("clean output was reported as a leak")
	}
}

// fatalStop is what fakeTB.Fatalf panics with, so a test can stop the helper it calls.
type fatalStop struct{}

func (f *fakeTB) Fatalf(format string, args ...any) {
	f.failed = true
	f.msgs = append(f.msgs, fmt.Sprintf(format, args...))
	panic(fatalStop{})
}

// callFatal runs fn with f and reports whether it called Fatalf.
func callFatal(f *fakeTB, fn func()) (fatal bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(fatalStop); !ok {
				panic(r)
			}
			fatal = true
		}
	}()
	fn()
	return false
}

// TestRegisterValue_TooShortRefused: a value too short to scan for reliably fails the test, so
// a test cannot believe it is checking something it is not.
func TestRegisterValue_TooShortRefused(t *testing.T) {
	f := &fakeTB{TB: t}
	if !callFatal(f, func() { RegisterValue(f, "abc") }) {
		t.Fatal("RegisterValue accepted a 3-character value")
	}
}

// TestParseDecrypted_BadLineWithheld: a decrypted line that is not NAME=value fails the test
// without printing the line, which may be a value (invariant 3, review finding 4).
func TestParseDecrypted_BadLineWithheld(t *testing.T) {
	secret := "c2VjcmV0LXZhbHVlLXdpdGgtbm8tZXF1YWxzLXNpZ24"
	for _, out := range []string{"MYAPP_A=" + "x1234567890\n" + secret + "\n", "=" + secret + "\n"} {
		f := &fakeTB{TB: t}
		if !callFatal(f, func() { parseDecrypted(f, []byte(out)) }) {
			t.Fatalf("a bad line was accepted")
		}
		for _, m := range f.msgs {
			if strings.Contains(m, secret) {
				t.Errorf("the failure message prints the line: %s", m)
			}
		}
	}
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

var (
	fakeOnce sync.Once
	fakeDir  string
	fakeBin  string
	fakeErr  error
)

// TestMain removes the fakeserve build, if one was made, once the package's tests are done.
func TestMain(m *testing.M) {
	code := m.Run()
	if fakeDir != "" {
		_ = os.RemoveAll(fakeDir)
	}
	os.Exit(code)
}

// fakeServe builds testdata/fakeserve once, into a directory TestMain removes.
func fakeServe(t *testing.T) string {
	t.Helper()
	fakeOnce.Do(func() {
		dir, err := os.MkdirTemp("", "mintmark-fakeserve-")
		if err != nil {
			fakeErr = err
			return
		}
		fakeDir = dir
		fakeBin = filepath.Join(dir, "fakeserve")
		out, err := exec.Command("go", "build", "-o", fakeBin, "./testdata/fakeserve").CombinedOutput()
		if err != nil {
			fakeErr = fmt.Errorf("%v\n%s", err, out)
		}
	})
	if fakeErr != nil {
		t.Fatal(fakeErr)
	}
	return fakeBin
}

func fakeOpts(t *testing.T, mode string) ServeOptions {
	return ServeOptions{Config: "listen: \"{{listen}}\"\n", Env: []string{"FAKESERVE_MODE=" + mode}, binary: fakeServe(t)}
}

// TestStartServe_ReadyAndProbeKept: StartServe returns once the server has logged that it is
// listening and answered; the probe's body is kept for the leak check (review finding 8).
func TestStartServe_ReadyAndProbeKept(t *testing.T) {
	m := StartServe(t, fakeOpts(t, "ok"))
	if len(m.bodies) != 1 || !strings.Contains(string(m.bodies[0]), "fake") {
		t.Fatalf("probe body not kept: %q", m.bodies)
	}
	if r := m.Do("GET", "/v1/signing-key", "", "", nil); r.Status != 200 {
		t.Fatalf("Do: %d", r.Status)
	}
	if code := m.Stop(); code != 0 && code != -1 {
		t.Logf("exit %d after SIGTERM", code)
	}
}

// TestStartServe_HangFailsInBoundedTime: a server that accepts and never answers fails the
// test within the wait, instead of hanging it (review finding 6).
func TestStartServe_HangFailsInBoundedTime(t *testing.T) {
	old := startWait
	startWait = 2 * time.Second
	defer func() { startWait = old }()
	f := &fakeTB{TB: t}
	start := time.Now()
	if !callFatal(f, func() { StartServe(f, fakeOpts(t, "hang")) }) {
		t.Fatal("StartServe accepted a server that never answers")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("StartServe took %s to give up", d)
	}
}

// TestStartServe_NotListeningIsNotReady: a server on the port that has not logged its listen
// events is not taken for the minter (review finding 6, the port race).
func TestStartServe_NotListeningIsNotReady(t *testing.T) {
	old := startWait
	startWait = 2 * time.Second
	defer func() { startWait = old }()
	f := &fakeTB{TB: t}
	if !callFatal(f, func() { StartServe(f, fakeOpts(t, "silent")) }) {
		t.Fatal("StartServe took a server that never logged ready")
	}
}

// TestStop_SignalsTheGroup: Stop's SIGTERM reaches the server's children too, so a child
// such as ssh-keygen is not orphaned when the server exits cleanly (re-review nit 4).
func TestStop_SignalsTheGroup(t *testing.T) {
	m := StartServe(t, fakeOpts(t, "orphan"))
	var child struct {
		Event string `json:"event"`
		Pid   int    `json:"child_pid"`
	}
	for _, l := range strings.Split(string(m.Output()), "\n") {
		if json.Unmarshal([]byte(l), &child) == nil && child.Event == "child_started" {
			break
		}
	}
	if child.Pid == 0 {
		t.Fatal("fakeserve logged no child_pid")
	}
	m.Stop()
	deadline := time.Now().Add(5 * time.Second)
	for alive(child.Pid) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(child.Pid, syscall.SIGKILL)
			t.Fatal("the server's child outlived Stop")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// alive reports whether pid is a running process (a zombie counts as gone).
func alive(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	return i < 0 || i+2 >= len(s) || s[i+2] != 'Z'
}

// TestStop_KillsChildrenAndReturns: a server whose child holds the output pipe open and which
// ignores SIGTERM is still stopped, child included (review finding 7).
func TestStop_KillsChildrenAndReturns(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the 15s SIGTERM grace")
	}
	m := StartServe(t, fakeOpts(t, "child"))
	done := make(chan int)
	go func() { done <- m.Stop() }()
	select {
	case <-done:
	case <-time.After(40 * time.Second):
		t.Fatal("Stop did not return")
	}
}

// TestCheckResponseHeaders: the N9 check Minter.Do applies refuses each broken rule.
func TestCheckResponseHeaders(t *testing.T) {
	good := func() http.Header {
		return http.Header{"Cache-Control": {"no-store"}, "Content-Type": {"application/json; charset=utf-8"}}
	}
	if err := CheckResponseHeaders(200, good(), []byte("{}\n")); err != nil {
		t.Fatalf("good response refused: %v", err)
	}
	for name, c := range map[string]struct {
		status int
		change func(http.Header)
		body   string
	}{
		"no Cache-Control":   {200, func(h http.Header) { h.Del("Cache-Control") }, "{}\n"},
		"a Server header":    {200, func(h http.Header) { h.Set("Server", "x") }, "{}\n"},
		"text body":          {200, func(h http.Header) { h.Set("Content-Type", "text/plain") }, "{}\n"},
		"no newline":         {200, func(http.Header) {}, "{}"},
		"two newlines":       {200, func(http.Header) {}, "{}\n\n"},
		"not JSON":           {200, func(http.Header) {}, "x\n"},
		"401 without Bearer": {401, func(http.Header) {}, "{}\n"},
		"405 without Allow":  {405, func(http.Header) {}, ""},
	} {
		h := good()
		c.change(h)
		if err := CheckResponseHeaders(c.status, h, []byte(c.body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
