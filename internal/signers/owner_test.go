//go:build unix

package signers

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestWriteAtomic_L1_OwnerAndSymlink: rewriting a file keeps its owner and group (as root: any
// ids; otherwise: another group the user is in), and a symbolic link is refused, its target
// left as it was (phase 4 review L1).
func TestWriteAtomic_L1_OwnerAndSymlink(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(p, []byte("old\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	uid, gid := -1, -1
	if os.Getuid() == 0 {
		uid, gid = 65534, 65534
	} else {
		groups, _ := os.Getgroups()
		for _, g := range groups {
			if g != os.Getgid() {
				gid = g
				break
			}
		}
	}
	if gid == -1 {
		t.Log("no other group to test owner keeping with")
	} else {
		if err := os.Lchown(p, uid, gid); err != nil {
			t.Fatal(err)
		}
		if err := WriteAtomic(p, []byte("new\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if int(st.Gid) != gid || (uid != -1 && int(st.Uid) != uid) {
			t.Errorf("owner %d:%d after the rewrite, want %d:%d", st.Uid, st.Gid, uid, gid)
		}
		if b, _ := os.ReadFile(p); string(b) != "new\n" {
			t.Errorf("content %q", b)
		}
	}

	link := filepath.Join(dir, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(p)
	err := WriteAtomic(link, []byte("via link\n"), 0o644)
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink: %v", err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced")
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Error("the link's target changed")
	}
}
