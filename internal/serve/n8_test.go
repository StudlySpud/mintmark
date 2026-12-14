package serve_test

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
)

// TestServe_N8_NotDumpableNoCore: US4 scenario 6, N8, research R8. The running minter's core
// limit is 0, and it is non-dumpable: the kernel then makes its /proc files root's, so another
// process of the same user cannot read its memory.
func TestServe_N8_NotDumpableNoCore(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	limits := string(mustRead(t, fmt.Sprintf("/proc/%d/limits", m.Pid())))
	found := false
	for _, l := range strings.Split(limits, "\n") {
		if strings.HasPrefix(l, "Max core file size") {
			found = true
			if fs := strings.Fields(l); len(fs) < 6 || fs[4] != "0" || fs[5] != "0" {
				t.Errorf("core limit: %q, want 0 0", l)
			}
		}
	}
	if !found {
		t.Fatalf("no core limit in /proc/%d/limits", m.Pid())
	}
	fi, err := os.Stat(fmt.Sprintf("/proc/%d/environ", m.Pid()))
	if err != nil {
		t.Fatal(err)
	}
	if os.Getuid() == 0 {
		t.Log("running as root: /proc files are root's either way, so dumpability is checked only as a normal user (CI)")
		return
	}
	if uid := fi.Sys().(*syscall.Stat_t).Uid; uid != 0 {
		t.Errorf("/proc/%d/environ is owned by %d, not root: the minter is dumpable", m.Pid(), uid)
	}
}
