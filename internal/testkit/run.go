package testkit

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const canaryPrefix = "mmcanary-"

var (
	canaryMu sync.Mutex
	canaries []string
)

// Canary returns a new, recognisable fake secret value and remembers it, so that CheckNoLeak
// can fail any test where it shows up in output (N2). label only helps a reader.
func Canary(label string) string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	v := canaryPrefix + label + "-" + hex.EncodeToString(b[:])
	canaryMu.Lock()
	canaries = append(canaries, v)
	canaryMu.Unlock()
	return v
}

// IsCanary reports whether v was made by Canary.
func IsCanary(v string) bool {
	canaryMu.Lock()
	defer canaryMu.Unlock()
	for _, c := range canaries {
		if c == v {
			return true
		}
	}
	return false
}

var registered []string

// RegisterValue remembers a secret value that did not come from Canary, such as one the minter
// generated and a test learned by decrypting its file, so that CheckNoLeak finds it too
// (research R13 of milestone 4). A value shorter than 8 bytes cannot be scanned for reliably
// and fails the test.
func RegisterValue(t testing.TB, v string) {
	t.Helper()
	if len(v) < 8 {
		t.Fatalf("testkit.RegisterValue: a %d-byte value is too short to scan for", len(v))
	}
	canaryMu.Lock()
	registered = append(registered, v)
	canaryMu.Unlock()
}

func isRegistered(v string) bool {
	canaryMu.Lock()
	defer canaryMu.Unlock()
	return slices.Contains(registered, v)
}

// CheckNoLeak fails the test if any canary value, the canary prefix, or any registered value
// appears in outputs.
func CheckNoLeak(t testing.TB, outputs ...[]byte) {
	t.Helper()
	canaryMu.Lock()
	vals := slices.Clone(registered)
	canaryMu.Unlock()
	for _, out := range outputs {
		if bytes.Contains(out, []byte(canaryPrefix)) {
			t.Errorf("a secret value appeared in output (N2):\n%s", out)
			continue
		}
		for _, v := range vals {
			if bytes.Contains(out, []byte(v)) {
				t.Errorf("a generated secret value appeared in output (N2):\n%s", out)
				break
			}
		}
	}
}

// Result is what one run of the mintmark command produced.
type Result struct {
	Code    int
	Stdout  []byte
	Stderr  []byte
	Elapsed time.Duration // wall time of the run
}

var (
	buildOnce sync.Once
	binPath   string
	buildErr  error
)

// Binary builds the mintmark command once per test binary and returns its path.
func Binary(t testing.TB) string {
	t.Helper()
	buildOnce.Do(func() {
		_, file, _, _ := runtime.Caller(0)
		root := filepath.Join(filepath.Dir(file), "..", "..")
		dir, err := os.MkdirTemp("", "mintmark-test-bin-")
		if err != nil {
			buildErr = err
			return
		}
		binPath = filepath.Join(dir, "mintmark")
		cmd := exec.Command("go", "build", "-o", binPath, "./cmd/mintmark")
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = errors.New(err.Error() + "\n" + string(out))
		}
	})
	if buildErr != nil {
		t.Fatalf("building mintmark: %v", buildErr)
	}
	return binPath
}

// OfflineEnv is an environment in which any network connection fails: every proxy variable
// points at a port nothing listens on, and Go may not fetch modules.
var OfflineEnv = []string{
	"HTTP_PROXY=http://127.0.0.1:9", "HTTPS_PROXY=http://127.0.0.1:9", "ALL_PROXY=http://127.0.0.1:9",
	"http_proxy=http://127.0.0.1:9", "https_proxy=http://127.0.0.1:9", "all_proxy=http://127.0.0.1:9",
	"NO_PROXY=", "no_proxy=", "GOPROXY=off",
}

// Verify runs mintmark verify in dir with args and returns what it produced. Every scenario
// that goes through it is also checked, so that no test can forget to:
//   - for leaks: no secret value on standard output or standard error, in any of the runs (N2);
//   - offline: run again with the network unreachable, the output is identical (F15, FR-015);
//   - in JSON mode: run again with --json, the exit code is the same (FR-014).
func Verify(t testing.TB, dir string, args ...string) Result {
	t.Helper()
	res := runMintmark(t, dir, nil, append([]string{"verify"}, args...)...)
	off := runMintmark(t, dir, OfflineEnv, append([]string{"verify"}, args...)...)
	if off.Code != res.Code || !bytes.Equal(off.Stdout, res.Stdout) || !bytes.Equal(off.Stderr, res.Stderr) {
		t.Errorf("verify %s differs offline (F15):\nonline exit %d:\n%s%s\noffline exit %d:\n%s%s",
			strings.Join(args, " "), res.Code, res.Stdout, res.Stderr, off.Code, off.Stdout, off.Stderr)
	}
	if !slices.Contains(args, "--json") {
		js := runMintmark(t, dir, nil, append([]string{"verify", "--json"}, args...)...)
		if js.Code != res.Code {
			t.Errorf("verify %s: exit %d in text mode, %d with --json:\n%s%s",
				strings.Join(args, " "), res.Code, js.Code, js.Stdout, js.Stderr)
		}
	}
	return res
}

// RunEnv is Run with env added to the tool environment (for SSH_AUTH_SOCK, SOPS_AGE_KEY_FILE).
func RunEnv(t testing.TB, dir string, env []string, args ...string) Result {
	t.Helper()
	return runMintmark(t, dir, env, args...)
}

// Run runs the mintmark command in dir with args, checking its output for leaks.
func Run(t testing.TB, dir string, args ...string) Result {
	t.Helper()
	return runMintmark(t, dir, nil, args...)
}

func runMintmark(t testing.TB, dir string, env []string, args ...string) Result {
	t.Helper()
	cmd := exec.Command(Binary(t), args...)
	cmd.Dir = dir
	cmd.Env = toolEnv(env)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Elapsed: time.Since(start)}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.Code = exit.ExitCode()
	default:
		t.Fatalf("running mintmark %s: %v", strings.Join(args, " "), err)
	}
	CheckNoLeak(t, res.Stdout, res.Stderr)
	return res
}
