package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestHelperAppend is not a test: TestAudit_FR018_ConcurrentAppends runs the test binary as a
// second process that appends through it.
func TestHelperAppend(t *testing.T) {
	dir := os.Getenv("AUDIT_HELPER_DIR")
	if dir == "" {
		t.Skip("helper process only")
	}
	n, _ := strconv.Atoi(os.Getenv("AUDIT_HELPER_N"))
	for i := 0; i < n; i++ {
		if err := Append(dir, os.Getenv("AUDIT_HELPER_FILE"), Line(time.Now(), "info", "helper", F("i", i), F("pad", strings.Repeat("y", 500)))); err != nil {
			t.Fatal(err)
		}
	}
}

func readLines(t *testing.T, p string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var v map[string]any
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatalf("line is not one JSON object: %q", sc.Text())
		}
		out = append(out, v)
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		t.Fatal("the file does not end with a newline")
	}
	return out
}

// TestAudit_FR018_ConcurrentAppends: the minter and an admin command append at once: two
// processes, each thousands of lines, every line whole, none lost (N20).
func TestAudit_FR018_ConcurrentAppends(t *testing.T) {
	dir := t.TempDir()
	const n = 2000
	var cmds []*exec.Cmd
	for p := 0; p < 2; p++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperAppend$", "-test.count=1")
		cmd.Env = append(os.Environ(), "AUDIT_HELPER_DIR="+dir, "AUDIT_HELPER_N="+strconv.Itoa(n), "AUDIT_HELPER_FILE="+AuditFile)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds = append(cmds, cmd)
	}
	// And this process too, as a third writer.
	for i := 0; i < n; i++ {
		if err := Append(dir, AuditFile, Line(time.Now(), "info", "local", F("i", i))); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range cmds {
		if err := c.Wait(); err != nil {
			t.Fatalf("helper: %v", err)
		}
	}
	lines := readLines(t, filepath.Join(dir, AuditFile))
	if len(lines) != 3*n {
		t.Fatalf("%d lines, want %d", len(lines), 3*n)
	}
}

// TestAudit_FR018_AttemptsRotate: attempts.jsonl rotates once it reaches 10 MiB, to .1 to .5,
// the oldest deleted: never more than six files, and no line split between two of them.
func TestAudit_FR018_AttemptsRotate(t *testing.T) {
	dir := t.TempDir()
	line := Line(time.Now(), "warn", "attempt", F("pad", strings.Repeat("x", 64<<10)))
	per := RotateAt/len(line) + 1 // appends that fill one file past RotateAt
	for i := 0; i < per*8; i++ {
		if err := Append(dir, AttemptsFile, Line(time.Now(), "warn", "attempt", F("i", i), F("pad", strings.Repeat("x", 64<<10)))); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), AttemptsFile) {
			names = append(names, e.Name())
		}
	}
	if len(names) != 6 {
		t.Fatalf("attempts files: %v, want the file and .1 to .5", names)
	}
	for _, name := range names {
		fi, _ := os.Stat(filepath.Join(dir, name))
		if fi.Size() > RotateAt+int64(len(line))+64 {
			t.Errorf("%s holds %d bytes, past the limit by more than one line", name, fi.Size())
		}
		readLines(t, filepath.Join(dir, name))
	}
	// The oldest kept file holds later lines than any deleted one: the first lines are gone.
	first := readLines(t, filepath.Join(dir, AttemptsFile+".5"))
	if first[0]["i"].(float64) == 0 {
		t.Error("the oldest lines were kept instead of deleted")
	}
}

// TestAudit_FR018_AuditNeverRotated: audit.jsonl grows past the attempts limit and is never
// rotated or trimmed.
func TestAudit_FR018_AuditNeverRotated(t *testing.T) {
	dir := t.TempDir()
	pad := strings.Repeat("z", 64<<10)
	n := RotateAt/len(pad) + 20
	for i := 0; i < n; i++ {
		if err := Append(dir, AuditFile, Line(time.Now(), "info", "mint", F("i", i), F("pad", pad))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, AuditFile+".1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("audit.jsonl was rotated")
	}
	if got := len(readLines(t, filepath.Join(dir, AuditFile))); got != n {
		t.Fatalf("%d lines, want all %d", got, n)
	}
}

// TestAudit_FR018_Mode0600: both files and the lock are created readable by the owner only,
// whatever the umask.
func TestAudit_FR018_Mode0600(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{AuditFile, AttemptsFile} {
		if err := Append(dir, f, Line(time.Now(), "info", "x")); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{AuditFile, AttemptsFile, LockFile} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %04o, want 0600", f, fi.Mode().Perm())
		}
	}
	if err := Append(dir, "other.jsonl", []byte("{}\n")); err == nil {
		t.Error("appended to a file that is neither record file")
	}
}

// TestAudit_Kind: a write failure is named by its kind, never its text.
func TestAudit_Kind(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	err := Append(dir, AuditFile, []byte("{}\n"))
	if os.Geteuid() == 0 {
		t.Skip("root writes anyway")
	}
	if err == nil || Kind(err) != "permission denied" {
		t.Fatalf("err %v, kind %q", err, Kind(err))
	}
	if Kind(fmt.Errorf("x")) != "write failed" {
		t.Error("other kind")
	}
}

// TestAudit_L1_CutLineEnded: a line cut short by a crash or a failed write is ended before the
// next append, so the next event is a whole line of its own and the earlier lines are untouched
// (phase 4 review L1).
func TestAudit_L1_CutLineEnded(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, AuditFile)
	if err := os.WriteFile(p, []byte(`{"event":"whole"}`+"\n"+`{"event":"cut sh`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Append(dir, AuditFile, Line(time.Now(), "info", "next")); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(mustRead(t, p)), "\n"), "\n")
	if len(lines) != 3 || lines[0] != `{"event":"whole"}` || lines[1] != `{"event":"cut sh` {
		t.Fatalf("lines: %q", lines)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &v); err != nil || v["event"] != "next" {
		t.Fatalf("the next event did not stand alone: %q", lines[2])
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
