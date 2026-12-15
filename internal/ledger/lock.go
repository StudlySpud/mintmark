package ledger

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// LockSuffix names the lock file beside the ledger.
const LockSuffix = ".lock"

// lockPoll is how often a waiting render tries the lock again.
var lockPoll = 200 * time.Millisecond

// Lock is a held ledger lock: an exclusive flock on <ledger>.lock, released by Unlock or by the
// kernel when the holder dies (research R8).
type Lock struct{ f *os.File }

// TakeLock takes the lock for the ledger at path, trying every 200 ms until timeout. The
// holder's process ID is written into the lock file so a waiting render can name it.
func TakeLock(path string, timeout time.Duration) (*Lock, error) {
	lp := path + LockSuffix
	f, err := os.OpenFile(lp, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cannot open the lock file %s: %v", lp, err)
	}
	deadline := time.Now().Add(timeout)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			f.Close()
			return nil, fmt.Errorf("cannot lock %s: %v", lp, err)
		}
		if !time.Now().Before(deadline) {
			holder := ""
			if b, err := io.ReadAll(io.LimitReader(f, 32)); err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
					holder = fmt.Sprintf(", held by process %d", pid)
				}
			}
			f.Close()
			return nil, fmt.Errorf("the ledger is locked by another render or ledger command (lock file %s%s): gave up\nafter %s; run again once it finishes", lp, holder, timeout)
		}
		time.Sleep(lockPoll)
	}
	if err := f.Truncate(0); err == nil {
		f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	}
	return &Lock{f: f}, nil
}

// Unlock releases the lock.
func (l *Lock) Unlock() {
	if l == nil || l.f == nil {
		return
	}
	l.f.Truncate(0)
	unix.Flock(int(l.f.Fd()), unix.LOCK_UN)
	l.f.Close()
	l.f = nil
}
