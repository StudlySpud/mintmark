package testkit

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// DecryptValues decrypts a minted dotenv file with the pinned sops and the age identity in
// keyFile, given to the sops process only, and returns its NAME=value pairs. Every value is
// registered with RegisterValue, so any later output that holds it fails CheckNoLeak (research
// R13 of milestone 4: the minter has no test hook; tests learn its values this way).
func DecryptValues(t testing.TB, file []byte, keyFile string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "minted.env.sops")
	if err := os.WriteFile(p, file, 0o600); err != nil {
		t.Fatal(err)
	}
	out := run(t, dir, []string{"SOPS_AGE_KEY_FILE=" + keyFile}, nil, "sops", "--disable-version-check",
		"decrypt", "--input-type", "dotenv", "--output-type", "dotenv", p)
	return parseDecrypted(t, out)
}

// parseDecrypted splits decrypted dotenv into NAME=value pairs and registers every value. A
// line that is not NAME=value fails the test naming only its number and length, since the line
// may be a value (invariant 3).
func parseDecrypted(t testing.TB, out []byte) map[string]string {
	t.Helper()
	vals := map[string]string{}
	for i, line := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
		name, v, ok := strings.Cut(line, "=")
		if !ok || name == "" {
			t.Fatalf("decrypted file line %d (%d bytes, withheld) is not NAME=value", i+1, len(line))
		}
		RegisterValue(t, v)
		vals[name] = v
	}
	return vals
}

// ServeOptions configures a minter started by StartServe. Config is mintmark.yaml's content,
// in which "{{listen}}" is replaced with a free loopback address. Policy, SopsConfig and DataDir
// are paths the caller has prepared (a signed policy, its .sops.yaml, a data directory with
// operator_signers); SopsConfig may be empty to use the policy's sops_config_file.
type ServeOptions struct {
	Config     string
	Policy     string
	SopsConfig string
	DataDir    string
	Env        []string // added to the tool environment

	// CAFile, when set, says the configuration serves native TLS with a certificate this CA
	// issued (see TestCA): the minter's URL is https and every request trusts exactly this CA.
	CAFile string

	// binary replaces the mintmark binary, for the test kit's own tests of these helpers.
	binary string
}

// Minter is a running mintmark serve started by StartServe.
type Minter struct {
	URL string

	t       testing.TB
	cmd     *exec.Cmd
	client  *http.Client
	dataDir string
	addr    string // the listen address "{{listen}}" stood for
	config  string // the mintmark.yaml it runs with
	mu      sync.Mutex
	out     bytes.Buffer // stdout and stderr, interleaved
	bodies  [][]byte     // every response body read through Do
	done    chan struct{}
	code    int
	stopped bool
}

type lockedWriter struct{ m *Minter }

func (w lockedWriter) Write(p []byte) (int, error) {
	w.m.mu.Lock()
	defer w.m.mu.Unlock()
	return w.m.out.Write(p)
}

// newClient makes the client used for every request to a minter under test, with a timeout,
// so a server that accepts a connection and never answers fails the test instead of hanging
// it. With caFile it trusts exactly that CA, and nothing from the system.
func newClient(t testing.TB, caFile string) *http.Client {
	t.Helper()
	c := &http.Client{Timeout: 5 * time.Second}
	if caFile == "" {
		return c
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatalf("%s holds no certificate", caFile)
	}
	c.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return c
}

// Client is the HTTP client the test kit uses for this minter: it trusts the test CA when
// the minter serves TLS. A test that builds its own requests uses it.
func (m *Minter) Client() *http.Client { return m.client }

// startWait bounds how long StartServe waits for a minter to answer.
var startWait = 10 * time.Second

// freeAddr returns a loopback address with a port that was free a moment ago. Another process
// can take it before serve binds it; StartServe therefore also waits for serve's own log to say
// it got past listening, so a different server on the port is never mistaken for it.
func freeAddr(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// StartServe writes the configuration, runs the built binary's serve, and waits until its log
// shows it is listening (a "ready" or "not_ready" event, which serve logs only after binding,
// contract mintmark-config.md) and it answers HTTP with any status. If it exits first, the test
// fails with its output. On cleanup it is stopped and its output and every response body,
// readiness probes included, are checked with CheckNoLeak.
func StartServe(t testing.TB, o ServeOptions) *Minter {
	t.Helper()
	m := RunServe(t, o)
	deadline := time.Now().Add(startWait)
	for {
		select {
		case <-m.done:
			t.Fatalf("mintmark serve exited with %d before answering:\n%s", m.code, m.Output())
		default:
		}
		if m.listening() {
			if resp, err := m.client.Get(m.URL + "/v1/signing-key"); err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				m.mu.Lock()
				m.bodies = append(m.bodies, b)
				m.mu.Unlock()
				return m
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("mintmark serve did not answer within %s:\n%s", startWait, m.Output())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// RunServe starts serve as StartServe does but does not wait for it, for tests of startup
// failures: use Wait to get its exit code.
func RunServe(t testing.TB, o ServeOptions) *Minter {
	t.Helper()
	addr := freeAddr(t)
	cfg := filepath.Join(t.TempDir(), "mintmark.yaml")
	if err := os.WriteFile(cfg, []byte(strings.ReplaceAll(o.Config, "{{listen}}", addr)), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"serve", "--config", cfg}
	if o.Policy != "" {
		args = append(args, "--policy", o.Policy)
	}
	if o.SopsConfig != "" {
		args = append(args, "--sops-config", o.SopsConfig)
	}
	if o.DataDir != "" {
		args = append(args, "--data-dir", o.DataDir)
	}
	scheme := "http://"
	if o.CAFile != "" {
		scheme = "https://"
	}
	m := &Minter{URL: scheme + addr, t: t, done: make(chan struct{}), client: newClient(t, o.CAFile), dataDir: o.DataDir,
		addr: addr, config: cfg}
	bin := o.binary
	if bin == "" {
		bin = Binary(t)
	}
	m.cmd = exec.Command(bin, args...)
	// The minter generates a post-quantum key by default, which needs the image's OpenSSH.
	m.cmd.Env = toolEnv(append([]string{"PATH=" + HybridKeygenPath(t)}, o.Env...))
	// Its own process group, so Stop can kill serve's children (ssh-keygen) too, and a bounded
	// wait for the output pipes, which a surviving child would otherwise hold open for ever.
	m.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	m.cmd.WaitDelay = 5 * time.Second
	m.cmd.Stdout, m.cmd.Stderr = lockedWriter{m}, lockedWriter{m}
	if err := m.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		err := m.cmd.Wait()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			m.code = exit.ExitCode()
		}
		close(m.done)
	}()
	t.Cleanup(func() {
		m.Stop()
		m.mu.Lock()
		outs := append([][]byte{m.out.Bytes()}, m.bodies...)
		m.mu.Unlock()
		CheckNoLeak(t, append(outs, m.auditFiles()...)...)
	})
	return m
}

// Wait waits up to d for the process to exit and returns its exit code, failing the test if it
// is still running.
func (m *Minter) Wait(d time.Duration) int {
	m.t.Helper()
	select {
	case <-m.done:
		return m.code
	case <-time.After(d):
		m.t.Fatalf("mintmark serve still running after %s:\n%s", d, m.Output())
		return -1
	}
}

// Stop sends SIGTERM to the server's process group, so a child such as ssh-keygen is not left
// behind, waits up to 15 seconds (then kills the group), and returns the exit code. Calling it
// again returns the same code.
func (m *Minter) Stop() int {
	m.mu.Lock()
	already := m.stopped
	m.stopped = true
	m.mu.Unlock()
	if !already {
		select {
		case <-m.done:
		default:
			_ = syscall.Kill(-m.cmd.Process.Pid, syscall.SIGTERM)
			select {
			case <-m.done:
			case <-time.After(15 * time.Second):
				_ = syscall.Kill(-m.cmd.Process.Pid, syscall.SIGKILL)
				<-m.done
			}
		}
	}
	<-m.done
	return m.code
}

// listening reports whether serve has logged an event it logs only after binding its port.
func (m *Minter) listening() bool {
	for _, e := range m.LogEvents() {
		if e == "ready" || e == "not_ready" {
			return true
		}
	}
	return false
}

// Pid is the server's process id.
func (m *Minter) Pid() int { return m.cmd.Process.Pid }

// ConfigPath is the mintmark.yaml the server runs with, for commands that read it too
// (mintmark healthcheck).
func (m *Minter) ConfigPath() string { return m.config }

// Output is everything the server has written to stdout and stderr so far.
func (m *Minter) Output() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.out.Bytes())
}

// LogEvents returns the "event" field of every JSON log line so far, in order.
func (m *Minter) LogEvents() []string {
	var evs []string
	sc := bufio.NewScanner(bytes.NewReader(m.Output()))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, `"event":"`); i >= 0 {
			rest := line[i+len(`"event":"`):]
			if j := strings.IndexByte(rest, '"'); j >= 0 {
				evs = append(evs, rest[:j])
			}
		}
	}
	return evs
}

// WaitEvents waits up to 5 seconds until the log holds at least n lines of event, and returns
// how many it holds. The minter logs before it answers, but its output reaches the test through
// a pipe copied by another goroutine, so a line can arrive after the response: a test counting
// lines of a running minter waits for them with this rather than reading the log at once.
func (m *Minter) WaitEvents(event string, n int) int {
	deadline := time.Now().Add(5 * time.Second)
	for {
		count := 0
		for _, e := range m.LogEvents() {
			if e == event {
				count++
			}
		}
		if count >= n || time.Now().After(deadline) {
			return count
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Response is one HTTP exchange with the minter.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Do sends one request. token, when not empty, goes in a Bearer header; contentType, when not
// empty, in Content-Type. The body read is kept for the leak check at cleanup.
func (m *Minter) Do(method, path, token, contentType string, body []byte) Response {
	m.t.Helper()
	req, err := http.NewRequest(method, m.URL+path, bytes.NewReader(body))
	if err != nil {
		m.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return m.Send(req)
}

// Send sends a request built by the caller (two of a header, a body with no Content-Length),
// with Do's checks: the body is kept for the leak check, and the headers are checked with
// CheckResponseHeaders.
func (m *Minter) Send(req *http.Request) Response {
	m.t.Helper()
	method, path := req.Method, req.URL.Path
	resp, err := m.client.Do(req)
	if err != nil {
		m.t.Fatalf("%s %s: %v\n%s", method, path, err, m.Output())
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		m.t.Fatal(err)
	}
	m.mu.Lock()
	m.bodies = append(m.bodies, b)
	m.mu.Unlock()
	if err := CheckResponseHeaders(resp.StatusCode, resp.Header, b); err != nil {
		m.t.Errorf("%s %s: %d: %v", method, path, resp.StatusCode, err)
	}
	return Response{Status: resp.StatusCode, Header: resp.Header, Body: b}
}

// Mint posts a mint request as JSON with token.
func (m *Minter) Mint(token string, request []byte) Response {
	m.t.Helper()
	return m.Do(http.MethodPost, "/v1/mint", token, "application/json", request)
}

// String describes the minter for failure messages.
func (m *Minter) String() string { return fmt.Sprintf("minter at %s (pid %d)", m.URL, m.Pid()) }

// CheckResponseHeaders applies contract mint-api.md's rules for every response (N9), so every
// request a test sends through Minter.Do is checked: Cache-Control: no-store; no Server header;
// a body, when there is one, is JSON as application/json; charset=utf-8 ending with one "\n";
// a 401 says WWW-Authenticate: Bearer; a 405 names Allow.
func CheckResponseHeaders(status int, h http.Header, body []byte) error {
	var problems []string
	if v := h.Values("Cache-Control"); len(v) != 1 || v[0] != "no-store" {
		problems = append(problems, fmt.Sprintf("Cache-Control %q, want no-store", v))
	}
	if v := h.Values("Server"); len(v) != 0 {
		problems = append(problems, fmt.Sprintf("a Server header %q", v))
	}
	if len(body) > 0 {
		if v := h.Get("Content-Type"); v != "application/json; charset=utf-8" {
			problems = append(problems, fmt.Sprintf("Content-Type %q for a body", v))
		}
		if !bytes.HasSuffix(body, []byte("\n")) || bytes.HasSuffix(body, []byte("\n\n")) || !json.Valid(body) {
			problems = append(problems, "the body is not one JSON value ending with one newline")
		}
	}
	if status == http.StatusUnauthorized && h.Get("WWW-Authenticate") != "Bearer" {
		problems = append(problems, "a 401 without WWW-Authenticate: Bearer")
	}
	if status == http.StatusMethodNotAllowed && h.Get("Allow") == "" {
		problems = append(problems, "a 405 without Allow")
	}
	if status == http.StatusTooManyRequests {
		if n, err := strconv.Atoi(h.Get("Retry-After")); err != nil || n < 1 || strconv.Itoa(n) != h.Get("Retry-After") {
			problems = append(problems, fmt.Sprintf("a 429 with Retry-After %q, want whole seconds of at least 1", h.Get("Retry-After")))
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// WriteConfig replaces the running minter's mintmark.yaml with content, in which "{{listen}}"
// is its own listen address, by writing a new file and renaming it over the old, as an editor
// or a deploy does: a check never reads it half-written.
func (m *Minter) WriteConfig(content string) {
	m.t.Helper()
	tmp := m.config + ".new"
	if err := os.WriteFile(tmp, []byte(strings.ReplaceAll(content, "{{listen}}", m.addr)), 0o600); err != nil {
		m.t.Fatal(err)
	}
	if err := os.Rename(tmp, m.config); err != nil {
		m.t.Fatal(err)
	}
}

// Signal sends sig to the server process alone (not its group: a child such as ssh-keygen
// must not get the minter's SIGHUP).
func (m *Minter) Signal(sig syscall.Signal) {
	m.t.Helper()
	if err := syscall.Kill(m.cmd.Process.Pid, sig); err != nil {
		m.t.Fatalf("signal %v: %v", sig, err)
	}
}

// LogLines returns every JSON log line so far as a map, in order; a line that is not one JSON
// object fails the test (N17). While the minter runs, a last line not yet ended by a newline is
// still being written and is left for a later call (phase 1 review L2); once it has exited, its
// output must end with a newline.
func (m *Minter) LogLines() []map[string]any {
	m.t.Helper()
	// Whether it has exited is read before its output is copied: an exit after the copy would
	// otherwise make a half-written last line look final (phase 1 review N4).
	exited := false
	select {
	case <-m.done:
		exited = true
	default:
	}
	out := m.Output()
	if !exited {
		out = out[:bytes.LastIndexByte(out, '\n')+1]
	}
	return parseJSONLines(m.t, "the minter's output", out)
}

// WaitLog waits up to timeout for the log to hold more than after lines of event, and returns
// the newest. A test reads how many there are first (len of LogLinesOf), acts, then waits for
// one more; a timeout fails the test with the output.
func (m *Minter) WaitLog(event string, after int, timeout time.Duration) map[string]any {
	m.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		lines := m.LogLinesOf(event)
		if len(lines) > after {
			return lines[len(lines)-1]
		}
		if time.Now().After(deadline) {
			m.t.Fatalf("no new %q log event within %s:\n%s", event, timeout, m.Output())
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// LogLinesOf returns the log lines whose event is event.
func (m *Minter) LogLinesOf(event string) []map[string]any {
	m.t.Helper()
	var out []map[string]any
	for _, l := range m.LogLines() {
		if l["event"] == event {
			out = append(out, l)
		}
	}
	return out
}

// AuditLines parses the data directory's audit.jsonl strictly (contract audit-log.md): every
// line one JSON object. A missing file is no lines.
func (m *Minter) AuditLines() []map[string]any {
	m.t.Helper()
	m.needDataDir()
	return readJSONLines(m.t, filepath.Join(m.dataDir, "audit.jsonl"))
}

// AttemptLines parses attempts.jsonl and its rotated files, oldest first (.5 to .1, then the
// current file), strictly.
func (m *Minter) AttemptLines() []map[string]any {
	m.t.Helper()
	m.needDataDir()
	var out []map[string]any
	for i := 5; i >= 1; i-- {
		out = append(out, readJSONLines(m.t, filepath.Join(m.dataDir, fmt.Sprintf("attempts.jsonl.%d", i)))...)
	}
	return append(out, readJSONLines(m.t, filepath.Join(m.dataDir, "attempts.jsonl"))...)
}

// needDataDir fails the test when the minter was started without a data directory, rather than
// reading audit files from the test's working folder (phase 1 review N1).
func (m *Minter) needDataDir() {
	m.t.Helper()
	if m.dataDir == "" {
		m.t.Fatalf("the minter was started without ServeOptions.DataDir: it has no audit files to read")
	}
}

// auditFiles returns the contents of every audit and attempts file in the data directory, for
// the leak check at cleanup.
func (m *Minter) auditFiles() [][]byte {
	if m.dataDir == "" {
		return nil
	}
	names, _ := filepath.Glob(filepath.Join(m.dataDir, "audit.jsonl*"))
	more, _ := filepath.Glob(filepath.Join(m.dataDir, "attempts.jsonl*"))
	var out [][]byte
	for _, p := range append(names, more...) {
		if b, err := os.ReadFile(p); err == nil {
			out = append(out, b)
		}
	}
	return out
}

func readJSONLines(t testing.TB, p string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return parseJSONLines(t, p, b)
}

// parseJSONLines parses b as JSON lines, failing the test on any line that is not exactly one
// JSON object. The failure names the source and line number, not the line, which could hold a
// value.
func parseJSONLines(t testing.TB, source string, b []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	if len(b) == 0 {
		return nil
	}
	if !bytes.HasSuffix(b, []byte("\n")) {
		t.Fatalf("%s does not end with a newline", source)
	}
	for i, line := range bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n")) {
		dec := json.NewDecoder(bytes.NewReader(line))
		var v map[string]any
		if err := dec.Decode(&v); err != nil || v == nil || dec.More() {
			t.Fatalf("%s line %d (%d bytes, withheld) is not one JSON object", source, i+1, len(line))
		}
		out = append(out, v)
	}
	return out
}
