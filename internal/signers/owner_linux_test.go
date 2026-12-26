package signers

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// ownedBy is a file's FileInfo with another owner and group, as a colleague's file would have.
type ownedBy struct {
	fs.FileInfo
	uid, gid uint32
}

func (o ownedBy) Sys() any {
	st := *o.FileInfo.Sys().(*syscall.Stat_t)
	st.Uid, st.Gid = o.uid, o.gid
	return &st
}

// asOrdinaryUser runs f with the file access of a user who is not root, and gives it that user's
// ids. A test run as root changes this thread's filesystem ids only, for as long as f runs.
func asOrdinaryUser(t *testing.T, f func(uid, gid uint32)) {
	t.Helper()
	if os.Geteuid() != 0 {
		f(uint32(os.Geteuid()), uint32(os.Getegid()))
		return
	}
	const nobody = 65534
	runtime.LockOSThread()
	geteuid = func() int { return nobody }
	defer func() {
		geteuid = os.Geteuid
		err1, err2 := syscall.Setfsuid(0), syscall.Setfsgid(0)
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2) // still locked: the thread ends with the test
		}
		runtime.UnlockOSThread()
	}()
	if err := errors.Join(syscall.Setfsgid(nobody), syscall.Setfsuid(nobody)); err != nil {
		t.Fatal(err)
	}
	f(nobody, nobody)
}

// TestKeepOwner_FR006_FR007: a user who is not root may replace a colleague's file when the group
// stays and may read it (#62). A private file, and one whose group cannot be kept, are refused, and
// so is every case as root.
func TestKeepOwner_FR006_FR007(t *testing.T) {
	const other = 54321
	asOrdinaryUser(t, func(uid, gid uint32) {
		f, err := os.CreateTemp("", "mintmark-owner-*")
		if err != nil {
			t.Fatal(err)
		}
		defer os.Remove(f.Name())
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name     string
			uid, gid uint32
			mode     fs.FileMode
			ok       bool
		}{
			{"own file", uid, gid, 0o600, true},
			{"a colleague's, shared through the group", other, gid, 0o664, true},
			{"a colleague's, readable by the group", other, gid, 0o640, true},
			{"a colleague's private file", other, gid, 0o600, false},
			{"another group", other, other, 0o664, false},
			{"own file, another group", uid, other, 0o664, false},
		} {
			err := keepOwner(f, ownedBy{fi, c.uid, c.gid}, c.mode)
			if (err == nil) != c.ok || !c.ok && !errors.Is(err, ErrOwner) {
				t.Errorf("%s: %v, want accepted %v", c.name, err, c.ok)
			}
		}
		was := geteuid
		geteuid = func() int { return 0 }
		if err := keepOwner(f, ownedBy{fi, other, gid}, 0o664); !errors.Is(err, ErrOwner) {
			t.Errorf("as root, a file that cannot keep its owner: %v, want refused", err)
		}
		geteuid = was
	})
}

// TestCanWrite_FR005: it gives WriteAtomic's own refusals, and leaves the file and folder as they were.
func TestCanWrite_FR005(t *testing.T) {
	dir := t.TempDir()
	p, link := filepath.Join(dir, "a.seal"), filepath.Join(dir, "b.seal")
	if err := os.WriteFile(p, []byte("old\n"), 0o664); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	for path, ok := range map[string]bool{p: true, filepath.Join(dir, "new.seal"): true, link: false, filepath.Join(dir, "none", "x"): false} {
		err := CanWrite(path, 0o644)
		if (err == nil) != ok {
			t.Errorf("CanWrite(%s): %v, want ok %v", filepath.Base(path), err, ok)
		}
		if werr := WriteAtomic(filepath.Join(dir, "none", "x"), nil, 0o644); werr == nil {
			t.Error("WriteAtomic wrote into a folder that does not exist")
		}
	}
	if b, _ := os.ReadFile(p); string(b) != "old\n" {
		t.Errorf("the file now holds %q", b)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Errorf("the folder holds %v (%v), want the two files it had", entries, err)
	}
}
