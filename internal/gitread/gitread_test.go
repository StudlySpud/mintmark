package gitread

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

func repoWithHistory(t *testing.T) (*testkit.Repo, []string) {
	t.Helper()
	r := testkit.NewRepo(t)
	var commits []string
	r.WriteFile(".sops.yaml", []byte("creation_rules: [one]\n"))
	r.WriteFile("a.txt", []byte("first\n"))
	r.Commit("one")
	commits = append(commits, r.Git("rev-parse", "HEAD"))
	r.Git("tag", "v1")
	r.WriteFile(".sops.yaml", []byte("creation_rules: [two]\n"))
	r.WriteFile("dir/b.txt", []byte("second\n"))
	r.WriteFile("empty", nil)
	if err := os.Symlink("a.txt", r.Path("link")); err != nil {
		t.Fatal(err)
	}
	r.Commit("two")
	commits = append(commits, r.Git("rev-parse", "HEAD"))
	r.WriteFile("a.txt", []byte("third\n"))
	r.Commit("three")
	commits = append(commits, r.Git("rev-parse", "HEAD"))
	return r, commits
}

func TestOpen_ResolvesBranchTagAndCommit(t *testing.T) {
	r, commits := repoWithHistory(t)
	for ref, want := range map[string]string{
		"main": commits[2], "v1": commits[0], commits[1]: commits[1], commits[1][:10]: commits[1], "HEAD~1": commits[1],
	} {
		c, err := Open(r.Dir, ref)
		if err != nil {
			t.Errorf("Open(%q): %v", ref, err)
			continue
		}
		if c.ID() != want || c.Ref() != ref {
			t.Errorf("Open(%q) = %s (%s), want %s", ref, c.ID(), c.Ref(), want)
		}
	}
}

func TestOpen_RefusesBadRefs(t *testing.T) {
	r, _ := repoWithHistory(t)
	for _, ref := range []string{"", "-h", "--output=/tmp/x", "nosuchbranch", "main:a.txt"} {
		_, err := Open(r.Dir, ref)
		var e *Error
		if !errors.As(err, &e) {
			t.Errorf("Open(%q) = %v, want an *Error", ref, err)
			continue
		}
		if e.Hint != "" {
			t.Errorf("Open(%q): hint %q in a full clone", ref, e.Hint)
		}
	}
}

func TestOpen_ShallowCloneHint(t *testing.T) {
	r, commits := repoWithHistory(t)
	clone := filepath.Join(t.TempDir(), "clone")
	cmd := exec.Command("git", "clone", "-q", "--depth", "1", "file://"+r.Dir, clone)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	_, err := Open(clone, commits[0])
	var e *Error
	if !errors.As(err, &e) || !strings.Contains(e.Msg, "shallow") || !strings.Contains(e.Hint, "fetch-depth: 0") {
		t.Fatalf("Open in a shallow clone = %#v, want the fetch-the-base-branch hint", err)
	}
}

func TestFilesAndReadAll(t *testing.T) {
	r, commits := repoWithHistory(t)
	c, err := Open(r.Dir, commits[1])
	if err != nil {
		t.Fatal(err)
	}
	files, err := c.Files()
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]Mode{}
	var regular []File
	for _, f := range files {
		modes[f.Path] = f.Mode
		if f.Mode == Regular {
			regular = append(regular, f)
		}
	}
	want := map[string]Mode{".sops.yaml": Regular, "a.txt": Regular, "dir/b.txt": Regular, "empty": Regular, "link": Symlink}
	if len(modes) != len(want) {
		t.Fatalf("files %v, want %v", modes, want)
	}
	for p, m := range want {
		if modes[p] != m {
			t.Errorf("%s: mode %v, want %v", p, modes[p], m)
		}
	}
	got := map[string]string{}
	if err := c.ReadAll(regular, 1<<20, func(f File, d []byte) error {
		if d == nil {
			t.Errorf("%s: nil data", f.Path)
		}
		got[f.Path] = string(d)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for p, w := range map[string]string{"a.txt": "first\n", "dir/b.txt": "second\n", "empty": "", ".sops.yaml": "creation_rules: [two]\n"} {
		if got[p] != w {
			t.Errorf("%s = %q, want %q (from the commit, not the working tree)", p, got[p], w)
		}
	}
}

func TestReadAll_Bounded(t *testing.T) {
	r := testkit.NewRepo(t)
	r.WriteFile("big", []byte(strings.Repeat("x", 100)))
	r.WriteFile("small", []byte("ok"))
	r.Commit("c")
	c, err := Open(r.Dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	files, _ := c.Files()
	got := map[string]int{}
	if err := c.ReadAll(files, 10, func(f File, d []byte) error { got[f.Path] = len(d); return nil }); err != nil {
		t.Fatal(err)
	}
	if got["big"] != 11 || got["small"] != 2 {
		t.Errorf("lengths %v, want big 11 (limit+1) and small 2", got)
	}
}

// TestReadAll_OneProcess checks that reading many files runs a single git cat-file process
// (research R8), by putting a logging git first on PATH.
func TestReadAll_OneProcess(t *testing.T) {
	r, commits := repoWithHistory(t)
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "log")
	script := "#!/bin/sh\necho \"$*\" >> '" + log + "'\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	c, err := Open(r.Dir, commits[1])
	if err != nil {
		t.Fatal(err)
	}
	files, _ := c.Files()
	var regular []File
	for _, f := range files {
		if f.Mode == Regular {
			regular = append(regular, f)
		}
	}
	if err := c.ReadAll(regular, 1<<20, func(File, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "cat-file --batch"); n != 1 {
		t.Errorf("%d cat-file processes for %d files, want 1:\n%s", n, len(regular), data)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if !strings.HasPrefix(l, "-c core.fsmonitor=false ") {
			t.Errorf("git run without core.fsmonitor=false: %s", l)
		}
	}
}

func TestPreviousSopsYAML(t *testing.T) {
	r, commits := repoWithHistory(t)
	// At the third commit, .sops.yaml last changed in the second; before that it was [one].
	c, err := Open(r.Dir, commits[2])
	if err != nil {
		t.Fatal(err)
	}
	data, changedIn, ok, err := c.PreviousSopsYAML(1 << 20)
	if err != nil || !ok {
		t.Fatalf("PreviousSopsYAML: ok %v, err %v", ok, err)
	}
	if string(data) != "creation_rules: [one]\n" || changedIn != commits[1] {
		t.Errorf("got %q changed in %s, want [one] changed in %s", data, changedIn, commits[1])
	}
	// At the first commit it was only added: there is no previous version.
	c, _ = Open(r.Dir, commits[0])
	if _, _, ok, err := c.PreviousSopsYAML(1 << 20); ok || err != nil {
		t.Errorf("at the first commit: ok %v, err %v; want no previous version", ok, err)
	}
}
