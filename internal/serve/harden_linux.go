package serve

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// harden makes the process non-dumpable, so another process of the same user cannot read its
// memory or attach to it, and sets the core limit to 0 (N8, research R8). Either failing is
// fatal.
func harden() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("cannot make the process non-dumpable: %v", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("cannot set the core file limit to 0: %v", err)
	}
	return nil
}
