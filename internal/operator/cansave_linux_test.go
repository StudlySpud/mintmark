package operator

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// TestCanSave_FR005: edit's check before the editor opens. A file the user can read and not write,
// as a colleague's with mode 0644, is refused, and so is a new one in a folder they cannot write;
// nothing is changed or left behind either way.
func TestCanSave_FR005(t *testing.T) {
	repo, err := os.MkdirTemp("", "mintmark-cansave-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(repo)
	write := func(p string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(repo, p), []byte("content\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(repo, p), mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"ok", "closed"} {
		if err := os.Mkdir(filepath.Join(repo, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("ok/a.env.sops", 0o644)
	write("ok/readonly.env.sops", 0o444)
	if os.Geteuid() == 0 { // root may write anything: check as nobody, on this thread only
		const nobody = 65534
		for _, p := range []string{"", "ok", "ok/a.env.sops", "ok/readonly.env.sops"} {
			if err := os.Chown(filepath.Join(repo, p), nobody, nobody); err != nil {
				t.Fatal(err)
			}
		}
		runtime.LockOSThread()
		defer func() {
			if err := errors.Join(syscall.Setfsuid(0), syscall.Setfsgid(0)); err != nil {
				t.Fatal(err) // still locked: the thread ends with the test
			}
			runtime.UnlockOSThread()
		}()
		if err := errors.Join(syscall.Setfsgid(nobody), syscall.Setfsuid(nobody)); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Chmod(filepath.Join(repo, "closed"), 0o555); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]string{
		"ok/a.env.sops":            "",
		"ok/new.env.sops":          "",
		"ok/new/deep/x.env.sops":   "",
		"ok/readonly.env.sops":     "chmod g+w ok/readonly.env.sops",
		"closed/new.env.sops":      "cannot write closed/new.env.sops.seal",
		"closed/new/deep.env.sops": "cannot write closed/new/deep.env.sops.seal",
	} {
		err := canSave(repo, rel)
		switch {
		case want == "" && err != nil:
			t.Errorf("%s: %v, want accepted", rel, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "The editor was not opened and nothing was changed")):
			t.Errorf("%s: %v, want a refusal with %q", rel, err, want)
		}
	}
	if b, err := os.ReadFile(filepath.Join(repo, "ok/a.env.sops")); err != nil || string(b) != "content\n" {
		t.Errorf("the check changed the file: %q (%v)", b, err)
	}
	for dir, n := range map[string]int{"ok": 2, "closed": 0} {
		if e, err := os.ReadDir(filepath.Join(repo, dir)); err != nil || len(e) != n {
			t.Errorf("%s holds %v (%v), want %d files", dir, e, err, n)
		}
	}
}
