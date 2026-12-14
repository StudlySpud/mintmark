package testkit

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestTestCA_IssuesUsablePairs: an issued leaf verifies against the CA for 127.0.0.1 and
// localhost, its reported SHA-256 is the leaf's, a renewal into the same directory replaces it,
// and each option shapes the pair as documented (T002).
func TestTestCA_IssuesUsablePairs(t *testing.T) {
	ca := NewTestCA(t)
	dir := t.TempDir()
	p := ca.Issue(t, dir, TLSOptions{})
	pair, err := tls.LoadX509KeyPair(p.CertFile, p.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"127.0.0.1", "localhost"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.Pool, DNSName: name}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	sum := sha256.Sum256(leaf.Raw)
	if hex.EncodeToString(sum[:]) != p.SHA256 {
		t.Error("SHA256 is not the leaf's")
	}
	if st, _ := os.Stat(p.KeyFile); st.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", st.Mode().Perm())
	}
	p2 := ca.Issue(t, dir, TLSOptions{})
	if p2.SHA256 == p.SHA256 || p2.CertFile != p.CertFile {
		t.Error("a renewal into the same directory did not replace the certificate")
	}

	if _, err := tls.LoadX509KeyPair(ca.Issue(t, t.TempDir(), TLSOptions{MismatchedKey: true}).CertFile,
		filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("a missing key loaded")
	}
	mm := ca.Issue(t, t.TempDir(), TLSOptions{MismatchedKey: true})
	if _, err := tls.LoadX509KeyPair(mm.CertFile, mm.KeyFile); err == nil {
		t.Error("a mismatched key loaded")
	}
	old := ca.Issue(t, t.TempDir(), TLSOptions{NotAfter: time.Now().Add(-time.Minute)})
	if c := readLeaf(t, old.CertFile); !c.NotAfter.Before(time.Now()) {
		t.Error("NotAfter in the past was not honoured")
	}
	g := ca.Issue(t, t.TempDir(), TLSOptions{KeyMode: 0o640})
	if st, _ := os.Stat(g.KeyFile); st.Mode().Perm() != 0o640 {
		t.Errorf("KeyMode not honoured: %v", st.Mode().Perm())
	}
	nk := ca.Issue(t, t.TempDir(), TLSOptions{NoKey: true})
	if _, err := os.Stat(nk.KeyFile); err == nil {
		t.Error("NoKey wrote a key")
	}
}

func readLeaf(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestStartServe_TLS: with CAFile, StartServe talks HTTPS trusting exactly that CA; a client
// trusting another CA is refused (T002).
func TestStartServe_TLS(t *testing.T) {
	ca, p := IssueTLSPair(t, TLSOptions{})
	o := fakeOpts(t, "ok")
	o.Config = fmt.Sprintf("listen: \"{{listen}}\"\ntls:\n  cert_file: %s\n  key_file: %s\n", p.CertFile, p.KeyFile)
	o.CAFile = ca.CertFile
	m := StartServe(t, o)
	if !strings.HasPrefix(m.URL, "https://") {
		t.Fatalf("URL %s", m.URL)
	}
	if r := m.Do("GET", "/v1/signing-key", "", "", nil); r.Status != 200 {
		t.Fatalf("Do over TLS: %d", r.Status)
	}
	other := newClient(t, NewTestCA(t).CertFile)
	if _, err := other.Get(m.URL + "/v1/signing-key"); err == nil {
		t.Fatal("a client trusting another CA was served")
	}
}

// TestMinter_SignalAndWaitLog: Signal reaches the server, and WaitLog returns the new line,
// failing in bounded time when none comes (T003).
func TestMinter_SignalAndWaitLog(t *testing.T) {
	m := StartServe(t, fakeOpts(t, "ok"))
	before := len(m.LogLinesOf("hup"))
	m.Signal(syscall.SIGHUP)
	if l := m.WaitLog("hup", before, 5*time.Second); l["event"] != "hup" {
		t.Fatalf("WaitLog returned %v", l)
	}
	f := &fakeTB{TB: t}
	m2 := &Minter{t: f} // no output: nothing will ever arrive
	start := time.Now()
	if !callFatal(f, func() { m2.WaitLog("never", 0, 300*time.Millisecond) }) {
		t.Fatal("WaitLog did not fail without the event")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("WaitLog did not give up in time")
	}
}

// TestMinter_AuditAndAttemptLines: the audit and attempts files are read strictly, rotated
// attempts files oldest first, and their contents join the cleanup leak scan (T003).
func TestMinter_AuditAndAttemptLines(t *testing.T) {
	data := t.TempDir()
	o := fakeOpts(t, "audit")
	o.DataDir = data
	o.Env = append(o.Env, "FAKESERVE_AUDIT=marker-7f3a")
	m := StartServe(t, o)
	a := m.AuditLines()
	if len(a) != 1 || a[0]["note"] != "marker-7f3a" {
		t.Fatalf("audit lines %v", a)
	}
	at := m.AttemptLines()
	if len(at) != 2 || at[0]["n"] != float64(1) || at[1]["n"] != float64(2) {
		t.Fatalf("attempt lines %v", at)
	}
	found := false
	for _, b := range m.auditFiles() {
		found = found || strings.Contains(string(b), "marker-7f3a")
	}
	if !found {
		t.Fatal("the audit file is not among the outputs the leak check scans")
	}
}

// TestParseJSONLines_Strict: anything but one JSON object per line, newline-terminated, fails,
// and the failure does not quote the line (it could hold a value).
func TestParseJSONLines_Strict(t *testing.T) {
	good := []byte("{\"a\":1}\n{\"b\":2}\n")
	if got := parseJSONLines(t, "x", good); len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	for _, bad := range []string{"{\"a\":1}", "not json\n", "[1]\n", "{\"a\":1} {\"b\":2}\n", "null\n", "\n"} {
		f := &fakeTB{TB: t}
		if !callFatal(f, func() { parseJSONLines(f, "src", []byte(bad)) }) {
			t.Errorf("%q accepted", bad)
		}
		for _, msg := range f.msgs {
			if strings.Contains(msg, "not json") {
				t.Errorf("the failure quotes the line: %s", msg)
			}
		}
	}
}

// TestLogLines_PartialLineWhileRunning: while the minter runs, a line still being written is
// left for later instead of failing the test; after it exits, a missing final newline fails
// (phase 1 review L2).
func TestLogLines_PartialLineWhileRunning(t *testing.T) {
	m := &Minter{t: t, done: make(chan struct{})}
	m.out.WriteString("{\"event\":\"ready\"}\n{\"event\":\"conf")
	if got := m.LogLines(); len(got) != 1 || got[0]["event"] != "ready" {
		t.Fatalf("got %v", got)
	}
	m.out.WriteString("ig_reload\"}\n")
	if got := m.LogLinesOf("config_reload"); len(got) != 1 {
		t.Fatalf("the completed line was not read: %v", m.LogLines())
	}
	f := &fakeTB{TB: t}
	exited := &Minter{t: f, done: make(chan struct{})}
	close(exited.done)
	exited.out.WriteString("{\"event\":\"ready\"}\n{\"event\":\"cut")
	if !callFatal(f, func() { exited.LogLines() }) {
		t.Fatal("an exited minter's unterminated output was accepted")
	}
}

// TestAuditLines_NeedsDataDir: without a data directory the readers fail, instead of reading
// the test's working folder (phase 1 review N1).
func TestAuditLines_NeedsDataDir(t *testing.T) {
	for name, read := range map[string]func(*Minter){
		"AuditLines":   func(m *Minter) { m.AuditLines() },
		"AttemptLines": func(m *Minter) { m.AttemptLines() },
	} {
		f := &fakeTB{TB: t}
		if !callFatal(f, func() { read(&Minter{t: f}) }) {
			t.Errorf("%s read without a data directory", name)
		}
	}
}
