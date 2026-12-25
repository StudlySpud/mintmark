//go:build unix

package signers

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// geteuid is os.Geteuid; a test replaces it.
var geteuid = os.Geteuid

// keepOwner gives f, which will replace the existing file fi, that file's owner and group, so
// that rewriting a pinned file as root keeps it readable by the user render runs as (phase 4
// review L1).
//
// Only root can give a file to someone else, so in a checkout shared through a group a second
// member could never rewrite the first one's file (#62). For a user other than root the owner may
// therefore become that user, when the group stays the same and mode lets it read: everyone who
// shared the file through its group still does. A file with no group access, such as the ledger
// or the token store, never changes hands.
func keepOwner(f *os.File, fi fs.FileInfo, mode fs.FileMode) error {
	want, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	err := f.Chown(int(want.Uid), int(want.Gid))
	if err == nil {
		return nil
	}
	uid, gid, ok := owner(f)
	if ok && uid == want.Uid && gid == want.Gid {
		return nil // a filesystem that refuses chown, with nothing to change
	}
	if !errors.Is(err, fs.ErrPermission) {
		return err
	}
	if geteuid() != 0 && mode&0o040 != 0 {
		// Set by itself: the call above changed neither when it was refused the owner.
		_ = f.Chown(-1, int(want.Gid))
		if _, gid, ok := owner(f); ok && gid == want.Gid {
			return nil
		}
	}
	return ErrOwner
}

func owner(f *os.File) (uid, gid uint32, ok bool) {
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return st.Uid, st.Gid, true
}
