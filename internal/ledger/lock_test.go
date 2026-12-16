package ledger

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLock_Helper is not a test: run as a child process by TestLock_ReleasedWhenKilled, it takes
// the lock and waits to be killed.
func TestLock_Helper(t *testing.T) {
	p := os.Getenv("MINTMARK_LOCK_HELPER")
	if p == "" {
		t.Skip("helper process only")
	}
	if _, err := TakeLock(p, time.Second); err != nil {
		os.Exit(3)
	}
	os.Stdout.WriteString("locked\n")
	time.Sleep(time.Minute)
}

// TestLock_Exclusive: a second taker waits, then gives up naming the lock file and the holder's
// process ID; after Unlock it gets the lock at once.
func TestLock_Exclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ledger.json")
	l, err := TakeLock(p, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = TakeLock(p, 500*time.Millisecond)
	if err == nil {
		t.Fatal("a second lock was taken")
	}
	if d := time.Since(start); d < 450*time.Millisecond || d > 3*time.Second {
		t.Errorf("waited %v", d)
	}
	if !strings.Contains(err.Error(), p+LockSuffix) || !strings.Contains(err.Error(), "process "+strconv.Itoa(os.Getpid())) {
		t.Errorf("message: %v", err)
	}
	l.Unlock()
	l2, err := TakeLock(p, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("after unlock: %v", err)
	}
	l2.Unlock()
}

// TestLock_ReleasedWhenKilled: the kernel releases a dead holder's lock; no cleanup is needed.
func TestLock_ReleasedWhenKilled(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ledger.json")
	cmd := exec.Command(os.Args[0], "-test.run=^TestLock_Helper$")
	cmd.Env = append(os.Environ(), "MINTMARK_LOCK_HELPER="+p)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if line, _ := bufio.NewReader(out).ReadString('\n'); line != "locked\n" {
		cmd.Process.Kill()
		t.Fatalf("helper said %q", line)
	}
	if _, err := TakeLock(p, 300*time.Millisecond); err == nil || !strings.Contains(err.Error(), "process "+strconv.Itoa(cmd.Process.Pid)) {
		t.Errorf("while held: %v", err)
	}
	cmd.Process.Kill()
	cmd.Wait()
	l, err := TakeLock(p, 2*time.Second)
	if err != nil {
		t.Fatalf("after the holder died: %v", err)
	}
	l.Unlock()
}
