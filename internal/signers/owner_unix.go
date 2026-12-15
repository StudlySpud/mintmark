//go:build unix

package signers

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// keepOwner gives the file at tmp the owner and group of the existing file fi, so rewriting a
// pinned file as root keeps it readable by the user render runs as (phase 4 review L1). A
// failure matters only when the ids differ.
func keepOwner(f *os.File, fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	err := f.Chown(int(st.Uid), int(st.Gid))
	if err == nil {
		return nil
	}
	if cur, cerr := f.Stat(); cerr == nil {
		if cs, ok := cur.Sys().(*syscall.Stat_t); ok && cs.Uid == st.Uid && cs.Gid == st.Gid {
			return nil
		}
	}
	if errors.Is(err, fs.ErrPermission) {
		return errors.New("cannot keep the file's owner and group (run as its owner, or as root)")
	}
	return err
}
