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
		"main": commits[2], "refs/tags/v1": commits[0], commits[1]: commits[1], commits[1][:10]: commits[1], "HEAD~1": commits[1],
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
	if err := c.ReadAll(regular, 1<<20, func(f File, ct Content) error {
		d := ct.Head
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

// TestReadAll_Bounded checks the head and tail kept of each file: the head up to limit+1 bytes,
// and for a longer file its last limit bytes, so markers at the end of a large file are seen.
func TestReadAll_Bounded(t *testing.T) {
	r := testkit.NewRepo(t)
	r.WriteFile("big", []byte(strings.Repeat("x", 100)+"END"))
	r.WriteFile("near", []byte(strings.Repeat("y", 13)))
	r.WriteFile("small", []byte("ok"))
	r.WriteFile("after", []byte("still in step"))
	r.Commit("c")
	c, err := Open(r.Dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	files, _ := c.Files()
	got := map[string]Content{}
	if err := c.ReadAll(files, 10, func(f File, ct Content) error { got[f.Path] = ct; return nil }); err != nil {
		t.Fatal(err)
	}
	want := map[string]Content{
		"big":   {Head: []byte(strings.Repeat("x", 11)), Tail: []byte("xxxxxxxEND"), Gap: true},
		"near":  {Head: []byte(strings.Repeat("y", 11)), Tail: []byte("yy")},
		"small": {Head: []byte("ok")},
		"after": {Head: []byte("still in st"), Tail: []byte("ep")},
	}
	for p, w := range want {
		g := got[p]
		if string(g.Head) != string(w.Head) || string(g.Tail) != string(w.Tail) || g.Gap != w.Gap {
			t.Errorf("%s: got head %q tail %q gap %v, want head %q tail %q gap %v",
				p, g.Head, g.Tail, g.Gap, w.Head, w.Tail, w.Gap)
		}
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
	if err := c.ReadAll(regular, 1<<20, func(File, Content) error { return nil }); err != nil {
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

// TestOpen_Rereview4: a short name must be one branch or remote-tracking ref by Git's own lookup
// (L1: a tag only answers to its full name); refusals name what is there and suggest only names
// that exist (L2); the lookup runs in the C locale, so a translated warning cannot slip by (L3).
func TestOpen_Rereview4(t *testing.T) {
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	t.Setenv("LANGUAGE", "fr")
	r, commits := repoWithHistory(t)
	errOf := func(ref string) string {
		t.Helper()
		_, err := Open(r.Dir, ref)
		var e *Error
		if !errors.As(err, &e) {
			t.Fatalf("Open(%q) = %v, want an *Error", ref, err)
		}
		return e.Msg
	}

	// L1: a tag by its short name, with no branch of that name.
	if m := errOf("v1"); !strings.Contains(m, "--base v1 names only the tag refs/tags/v1, not a branch") ||
		!strings.Contains(m, "Name the base in full:\nrefs/tags/v1") {
		t.Errorf("v1: %s", m)
	}
	// L2: a file .git/main beside the branch: one ref and something that is not a ref.
	r.WriteFile(".git/main", []byte(commits[0]+"\n"))
	if m := errOf("main"); !strings.Contains(m, "Git finds more than one thing named main, refs/heads/main and something that is not a ref") {
		t.Errorf(".git/main: %s", m)
	}
	os.Remove(r.Path(".git/main"))
	// L2/L3: an abbreviated commit ID that a tag of the same name shadows: Git warns, and picks
	// the tag. The suggestion is the full commit ID, not refs/heads/<hex>.
	short := commits[1][:10]
	r.Git("tag", short, commits[0])
	m := errOf(short)
	if !strings.Contains(m, "the full commit ID (git rev-parse "+short+"^{commit})") || strings.Contains(m, "refs/heads/"+short) ||
		strings.Contains(m, "refs/remotes/") {
		t.Errorf("%s: %s", short, m)
	}
	if _, err := Open(r.Dir, commits[1]); err != nil {
		t.Errorf("full commit ID: %v", err)
	}
	r.Git("tag", "-d", short)

	// A local branch named like an abbreviated commit ID: Git reads the branch, and only its
	// "ambiguous" warning, in the C locale, shows the operator may have meant the commit.
	r.Git("branch", short, commits[0])
	if m := errOf(short); !strings.Contains(m, "--base "+short+" is ambiguous") ||
		!strings.Contains(m, "the full commit ID") {
		t.Errorf("branch %s: %s", short, m)
	}
}
