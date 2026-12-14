package testkit

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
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
	vals := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
		name, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("decrypted file has a line that is not NAME=value (line %q withheld)", name)
		}
		RegisterValue(v)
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
}

// Minter is a running mintmark serve started by StartServe.
type Minter struct {
	URL string

	t       testing.TB
	cmd     *exec.Cmd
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

// freeAddr returns a loopback address with a port that was free a moment ago.
func freeAddr(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// StartServe writes the configuration, runs the built binary's serve, and waits until it answers
// HTTP (any status) or exits. If it exits first, the test fails with its output. On cleanup it is
// stopped and its output and every response body read through Do are checked with CheckNoLeak.
func StartServe(t testing.TB, o ServeOptions) *Minter {
	t.Helper()
	m := RunServe(t, o)
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case <-m.done:
			t.Fatalf("mintmark serve exited with %d before answering:\n%s", m.code, m.Output())
		default:
		}
		resp, err := http.Get(m.URL + "/v1/signing-key")
		if err == nil {
			resp.Body.Close()
			return m
		}
		if time.Now().After(deadline) {
			t.Fatalf("mintmark serve did not answer within 10s:\n%s", m.Output())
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
	m := &Minter{URL: "http://" + addr, t: t, done: make(chan struct{})}
	m.cmd = exec.Command(Binary(t), args...)
	m.cmd.Env = toolEnv(o.Env)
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
		CheckNoLeak(t, outs...)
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

// Stop sends SIGTERM, waits up to 15 seconds (then kills), and returns the exit code. Calling it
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
			_ = m.cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-m.done:
			case <-time.After(15 * time.Second):
				_ = m.cmd.Process.Kill()
				<-m.done
			}
		}
	}
	<-m.done
	return m.code
}

// Pid is the server's process id.
func (m *Minter) Pid() int { return m.cmd.Process.Pid }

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
	resp, err := http.DefaultClient.Do(req)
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
	return Response{Status: resp.StatusCode, Header: resp.Header, Body: b}
}

// Mint posts a mint request as JSON with token.
func (m *Minter) Mint(token string, request []byte) Response {
	m.t.Helper()
	return m.Do(http.MethodPost, "/v1/mint", token, "application/json", request)
}

// String describes the minter for failure messages.
func (m *Minter) String() string { return fmt.Sprintf("minter at %s (pid %d)", m.URL, m.Pid()) }
