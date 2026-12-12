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
	"strings"
	"sync"
	"testing"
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

// CheckNoLeak fails the test if any canary value, or the canary prefix, appears in outputs.
func CheckNoLeak(t testing.TB, outputs ...[]byte) {
	t.Helper()
	for _, out := range outputs {
		if bytes.Contains(out, []byte(canaryPrefix)) {
			t.Errorf("a secret value appeared in output (N2):\n%s", out)
		}
	}
}

// Result is what one run of the mintmark command produced.
type Result struct {
	Code   int
	Stdout []byte
	Stderr []byte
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

// Verify runs mintmark verify in dir with args and returns what it produced. It fails the test
// if a secret value appears on standard output or standard error.
func Verify(t testing.TB, dir string, args ...string) Result {
	t.Helper()
	return Run(t, dir, append([]string{"verify"}, args...)...)
}

// Run runs the mintmark command in dir with args, checking its output for leaks.
func Run(t testing.TB, dir string, args ...string) Result {
	t.Helper()
	cmd := exec.Command(Binary(t), args...)
	cmd.Dir = dir
	cmd.Env = toolEnv(nil)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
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
