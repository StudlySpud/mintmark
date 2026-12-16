// Package gitread reads the files of one commit through the git command line (research R8):
// rev-parse to resolve the ref once, ls-tree to list files, and a single cat-file --batch
// process to read them. Nothing here writes to the repository or runs hooks.
package gitread

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Mode is a tree entry's kind.
type Mode int

const (
	// Regular is a file (100644 or 100755).
	Regular Mode = iota + 1
	// Symlink is a symbolic link (120000).
	Symlink
)

// File is one file of a commit.
type File struct {
	Path string // repository-relative, forward slashes
	Mode Mode
	OID  string
}

// Error is a reason git could not give what was asked: always "could not run" for verify.
type Error struct {
	Msg  string
	Hint string
}

func (e *Error) Error() string { return e.Msg }

// Commit is a resolved commit in a repository.
type Commit struct {
	dir string
	ref string
	id  string
}

// Open resolves ref to a commit in the repository at dir. A short name that more than one ref
// answers to, such as a tag named main beside the branch main, is refused: Git would quietly
// pick the tag, and whoever can push a tag would choose the base whose keys are trusted (phase 8
// re-review 2, N1/N2). A full name (refs/heads/main, refs/remotes/origin/main) is never ambiguous.
func Open(dir, ref string) (*Commit, error) {
	if ref == "" || strings.HasPrefix(ref, "-") {
		return nil, &Error{Msg: fmt.Sprintf("--base %q is not a valid ref", ref)}
	}
	if err := unambiguous(dir, ref); err != nil {
		return nil, err
	}
	out, err := run(dir, nil, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		var gerr *Error
		if errors.As(err, &gerr) {
			return nil, err
		}
		e := &Error{Msg: fmt.Sprintf("--base %s is not a commit in this repository", ref)}
		if shallow, _ := run(dir, nil, "rev-parse", "--is-shallow-repository"); strings.TrimSpace(string(shallow)) == "true" {
			e.Msg = fmt.Sprintf("--base %s is not in this shallow clone", ref)
			e.Hint = "fetch the base branch with its history before running verify (in GitHub Actions: actions/checkout with fetch-depth: 0)"
		}
		return nil, e
	}
	return &Commit{dir: dir, ref: ref, id: strings.TrimSpace(string(out))}, nil
}

// unambiguous refuses a short ref name unless Git itself resolves it to exactly one ref, with no
// "ambiguous" warning (phase 8 re-review 3, P1): Git's own lookup, not a copy of its rules,
// so a case-only twin on a case-insensitive filesystem (a tag MAIN beside the branch main on
// macOS or Windows) or a file $GIT_DIR/<name> is caught too. The name is the part before any
// ~, ^, : or @{ suffix (P3). A full name under refs/ and a full object ID are taken as they are.
func unambiguous(dir, ref string) error {
	name := ref
	if i := strings.IndexAny(name, "~^:"); i >= 0 {
		name = name[:i]
	}
	if i := strings.Index(name, "@{"); i >= 0 {
		name = name[:i]
	}
	if name == "" || strings.HasPrefix(name, "refs/") || objectID.MatchString(name) {
		return nil
	}
	// LC_ALL=C: the "ambiguous" warning is a translated message (re-review 4, L3).
	cmd := gitCmd(dir, []string{"LC_ALL=C", "LANGUAGE=C"}, "-c", "core.warnAmbiguousRefs=true", "rev-parse", "--symbolic-full-name", name) // name never starts with "-": Open refuses that; --end-of-options is echoed back here
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if e := gitMissing(err); e != err {
			return e
		}
		return nil // not a ref at all: Open's own lookup says so
	}
	full := strings.Fields(string(out))
	warned := strings.Contains(stderr.String(), "ambiguous")
	if !warned {
		switch {
		case len(full) == 1 && (strings.HasPrefix(full[0], "refs/heads/") || strings.HasPrefix(full[0], "refs/remotes/") || full[0] == "HEAD"):
			return nil // one branch, by Git's own lookup; a tag must be named in full (re-review 4, L1)
		case len(full) == 0 && abbrevID.MatchString(name):
			return nil // an abbreviated commit ID, not a ref
		}
	}

	// Say what is there, and suggest only full names that exist (re-review 4, L2).
	var matches, suggest []string
	if list, err := run(dir, nil, "for-each-ref", "--format=%(refname)"); err == nil {
		for _, r := range strings.Split(string(list), "\n") {
			for _, c := range []string{"refs/" + name, "refs/tags/" + name, "refs/heads/" + name, "refs/remotes/" + name, "refs/remotes/" + name + "/HEAD"} {
				if strings.EqualFold(r, c) {
					matches = append(matches, r)
					if !strings.HasPrefix(r, "refs/tags/") {
						suggest = append(suggest, r)
					}
				}
			}
		}
	}
	var what string
	switch {
	case len(matches) >= 2:
		what = "is ambiguous: it names " + strings.Join(matches, " and ")
	case !warned && len(full) == 1 && strings.HasPrefix(full[0], "refs/tags/"):
		what = "names only the tag " + full[0] + ", not a branch: a tag as the base must be named in full"
		suggest = []string{full[0]}
	case len(matches) == 1:
		what = "is ambiguous: Git finds more than one thing named " + name + ", " + matches[0] + " and something that is not a ref"
	default:
		what = "is ambiguous: Git finds more than one thing named " + name
	}
	if abbrevID.MatchString(name) {
		suggest = append(suggest, "the full commit ID (git rev-parse "+name+"^{commit})")
	}
	msg := fmt.Sprintf("--base %s %s.", ref, what)
	if len(suggest) > 0 {
		msg += fmt.Sprintf(" Name the base in full:\n%s", strings.Join(suggest, " or "))
	} else {
		msg += " Name the base in full, under refs/heads/ or refs/remotes/"
	}
	return &Error{
		Msg:  msg,
		Hint: "a tag or ref that shares a branch's name may have been pushed to change what is trusted: check where it came from",
	}
}

// objectID is a full commit ID, SHA-1 or SHA-256; abbrevID an abbreviated one.
var (
	objectID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	abbrevID = regexp.MustCompile(`^[0-9a-f]{4,64}$`)
)

// ID is the commit's full object ID.
func (c *Commit) ID() string { return c.id }

// Ref is the ref the commit was resolved from.
func (c *Commit) Ref() string { return c.ref }

// Files lists the commit's regular files and symlinks. Submodules are not files of the
// repository and are left out.
func (c *Commit) Files() ([]File, error) {
	out, err := run(c.dir, nil, "ls-tree", "-r", "-z", "--full-tree", c.id)
	if err != nil {
		return nil, err
	}
	var files []File
	for _, rec := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if rec == "" {
			continue
		}
		meta, path, ok := strings.Cut(rec, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 {
			return nil, &Error{Msg: "unexpected output from git ls-tree"}
		}
		var mode Mode
		switch fields[0] {
		case "100644", "100755":
			mode = Regular
		case "120000":
			mode = Symlink
		default:
			continue // submodule
		}
		files = append(files, File{Path: path, Mode: mode, OID: fields[2]})
	}
	return files, nil
}

// Content is what ReadAll keeps of one file: Head, its first limit+1 bytes at most, enough to
// tell that the file is over limit; and for a file longer than that, Tail, its last limit bytes
// at most, so that markers written at the end of a large file are still seen (SOPS writes its
// metadata last). Gap is true when bytes between Head and Tail were skipped.
type Content struct {
	Head []byte
	Tail []byte
	Gap  bool
}

// ReadAll reads the given files' contents in one cat-file --batch process, keeping a bounded
// Content of each. fn is called once per file, in order.
func (c *Commit) ReadAll(files []File, limit int64, fn func(f File, c Content) error) error {
	return readAll(c.dir, files, limit, fn)
}

// readAll reads blobs by object ID in one cat-file --batch process, as ReadAll describes.
func readAll(dir string, files []File, limit int64, fn func(f File, c Content) error) error {
	if len(files) == 0 {
		return nil
	}
	cmd := gitCmd(dir, nil, "cat-file", "--batch")
	var in bytes.Buffer
	for _, f := range files {
		in.WriteString(f.OID + "\n")
	}
	cmd.Stdin = &in
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return gitMissing(err)
	}
	r := bufio.NewReader(stdout)
	readErr := func() error {
		for _, f := range files {
			header, err := r.ReadString('\n')
			if err != nil {
				return &Error{Msg: "reading " + f.Path + " from git: " + err.Error()}
			}
			parts := strings.Fields(header)
			if len(parts) != 3 || parts[0] != f.OID || parts[1] != "blob" {
				return &Error{Msg: "git cat-file: " + strings.TrimSpace(header) + " for " + f.Path}
			}
			size, err := strconv.ParseInt(parts[2], 10, 64)
			if err != nil {
				return &Error{Msg: "git cat-file: bad size for " + f.Path}
			}
			keep := min(size, limit+1)
			var ct Content
			ct.Head = make([]byte, keep)
			if _, err := io.ReadFull(r, ct.Head); err != nil {
				return &Error{Msg: "reading " + f.Path + " from git: " + err.Error()}
			}
			rest := size - keep
			tail := min(rest, limit)
			if _, err := io.CopyN(io.Discard, r, rest-tail); err != nil {
				return &Error{Msg: "reading " + f.Path + " from git: " + err.Error()}
			}
			if tail > 0 {
				ct.Tail, ct.Gap = make([]byte, tail), rest > tail
				if _, err := io.ReadFull(r, ct.Tail); err != nil {
					return &Error{Msg: "reading " + f.Path + " from git: " + err.Error()}
				}
			}
			if _, err := r.Discard(1); err != nil { // the LF after the contents
				return &Error{Msg: "reading " + f.Path + " from git: " + err.Error()}
			}
			if err := fn(f, ct); err != nil {
				return err
			}
		}
		return nil
	}()
	io.Copy(io.Discard, r)
	waitErr := cmd.Wait()
	if readErr != nil {
		return readErr
	}
	if waitErr != nil {
		return &Error{Msg: "git cat-file: " + strings.TrimSpace(stderr.String())}
	}
	return nil
}

// Read reads one file of the commit. A missing file is reported with ok false.
func (c *Commit) Read(path string, limit int64) (data []byte, ok bool, err error) {
	files, err := c.Files()
	if err != nil {
		return nil, false, err
	}
	for _, f := range files {
		if f.Path == path && f.Mode == Regular {
			err = c.ReadAll([]File{f}, limit, func(_ File, ct Content) error { data = ct.Head; return nil })
			return data, err == nil, err
		}
	}
	return nil, false, nil
}

// PreviousSopsYAML returns .sops.yaml as it was before the last commit, up to this one, that
// changed it, and that commit's ID (F82). ok is false when .sops.yaml has never changed since it
// was added.
func (c *Commit) PreviousSopsYAML(limit int64) (data []byte, changedIn string, ok bool, err error) {
	out, err := run(c.dir, nil, "log", "-1", "--format=%H", c.id, "--", ".sops.yaml")
	if err != nil {
		return nil, "", false, err
	}
	changedIn = strings.TrimSpace(string(out))
	if changedIn == "" {
		return nil, "", false, nil
	}
	parent, err := run(c.dir, nil, "rev-parse", "--verify", "--quiet", changedIn+"^")
	if err != nil {
		return nil, changedIn, false, nil // the first commit
	}
	prev := &Commit{dir: c.dir, id: strings.TrimSpace(string(parent))}
	data, ok, err = prev.Read(".sops.yaml", limit)
	return data, changedIn, ok, err
}

// ErrUnmerged is the error StagedFiles gives for an index that holds unresolved merge conflicts.
var ErrUnmerged = &Error{Msg: "the index has unresolved merge conflicts", Hint: "resolve the conflicts and stage the result (git add) before running verify --staged"}

// StagedFiles lists the files in the repository's index, the files the next commit will hold, as
// `git ls-files --stage` gives them (verify --staged, issue #11). An index with an entry at a
// merge stage other than 0 is refused with ErrUnmerged. Submodules are left out, as in Files.
func StagedFiles(dir string) ([]File, error) {
	out, err := run(dir, nil, "ls-files", "--stage", "-z", "--full-name")
	if err != nil {
		return nil, err
	}
	var files []File
	for _, rec := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if rec == "" {
			continue
		}
		meta, path, ok := strings.Cut(rec, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 {
			return nil, &Error{Msg: "unexpected output from git ls-files"}
		}
		if fields[2] != "0" {
			return nil, ErrUnmerged
		}
		var mode Mode
		switch fields[0] {
		case "100644", "100755":
			mode = Regular
		case "120000":
			mode = Symlink
		default:
			continue // submodule
		}
		files = append(files, File{Path: path, Mode: mode, OID: fields[1]})
	}
	return dropIntentToAdd(dir, files)
}

// emptyBlob is the object ID of the empty blob, SHA-1 and SHA-256.
var emptyBlob = map[string]bool{
	"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391":                         true,
	"473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813": true,
}

// dropIntentToAdd leaves out paths added with git add -N (intent to add): they are in the index
// with the empty blob, but the next commit does not hold them (phase 4 review L1). Such a path is
// new, so it is neither in HEAD nor, as Git counts intent-to-add entries by default, among the
// staged changes; a real empty file is in one or the other.
func dropIntentToAdd(dir string, files []File) ([]File, error) {
	if !slices.ContainsFunc(files, func(f File) bool { return emptyBlob[f.OID] }) {
		return files, nil
	}
	keep := map[string]bool{}
	staged, err := run(dir, nil, "diff", "--cached", "--name-only", "-z", "--no-renames", "--ita-invisible-in-index", "--no-ext-diff")
	if err != nil {
		return nil, err
	}
	for _, p := range strings.Split(string(staged), "\x00") {
		keep[p] = true
	}
	if unborn, err := Unborn(dir); err != nil {
		return nil, err
	} else if !unborn {
		head, err := run(dir, nil, "ls-tree", "-r", "-z", "--name-only", "--full-tree", "HEAD")
		if err != nil {
			return nil, err
		}
		for _, p := range strings.Split(string(head), "\x00") {
			keep[p] = true
		}
	}
	return slices.DeleteFunc(files, func(f File) bool { return emptyBlob[f.OID] && !keep[f.Path] }), nil
}

// ReadStaged reads index files' contents from the object store, as ReadAll does for a commit.
// It never reads the working tree and never writes an object.
func ReadStaged(dir string, files []File, limit int64, fn func(f File, c Content) error) error {
	return readAll(dir, files, limit, fn)
}

// Unborn reports whether the repository has no commit yet: HEAD names a branch with no commit.
func Unborn(dir string) (bool, error) {
	if _, err := run(dir, nil, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"); err != nil {
		var gerr *Error
		if errors.As(err, &gerr) {
			return false, err
		}
		if _, err := run(dir, nil, "symbolic-ref", "--quiet", "HEAD"); err != nil {
			return false, nil // a detached HEAD that does not resolve is not "no commits"
		}
		return true, nil
	}
	return false, nil
}

// TopLevel returns the top directory of the Git checkout that holds dir.
func TopLevel(dir string) (string, error) {
	out, err := run(dir, nil, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// WorkingFiles lists the files Git would commit from the checkout at dir: tracked files and
// untracked files that are not ignored, relative to dir.
func WorkingFiles(dir string) ([]string, error) {
	out, err := run(dir, nil, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--deduplicate")
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, p := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// Ignored reports whether Git ignores the path p (absolute, or relative to dir) in the checkout
// at dir: a tracked file is not ignored, whatever .gitignore says.
func Ignored(dir, p string) (bool, error) {
	cmd := gitCmd(dir, nil, "check-ignore", "-q", "--", p)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &exit) && exit.ExitCode() == 1:
		return false, nil
	case errors.As(err, &exit):
		return false, fmt.Errorf("git check-ignore: %s", strings.TrimSpace(stderr.String()))
	}
	return false, gitMissing(err)
}

// gitCmd builds a git command that ignores system configuration, never prompts and never runs
// a filesystem monitor (research R8). No shell is involved.
func gitCmd(dir string, env []string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", append([]string{"-c", "core.fsmonitor=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0"), env...)
	return cmd
}

func run(dir string, env []string, args ...string) ([]byte, error) {
	cmd := gitCmd(dir, env, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if e := gitMissing(err); e != err {
			return nil, e
		}
		return nil, fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func gitMissing(err error) error {
	if errors.Is(err, exec.ErrNotFound) {
		return &Error{Msg: "git is not installed"}
	}
	return err
}

// Introduced is the commit where some exact content first appeared.
type Introduced struct {
	Commit    string
	Committed time.Time // the committer's date, as Git records it
	// Committer is the committer name the commit records: anyone can set it, so it is shown as
	// unverified.
	Committer string
}

// FirstWith finds the earliest commit, on this one's first-parent chain, that added a file with
// exactly data's bytes anywhere in the tree, comparing each commit (a merge too) with its first
// parent. On a branch that takes changes only through merges, that commit is the merge that
// brought the content in, so its date is when the content reached the branch, whatever dates a
// side branch's own commits claim (phase 8 re-review R1). ok is false when no commit did.
func (c *Commit) FirstWith(data []byte) (in Introduced, ok bool, err error) {
	cmd := gitCmd(c.dir, nil, "hash-object", "--stdin")
	cmd.Stdin = bytes.NewReader(data)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if e := gitMissing(err); e != err {
			return in, false, e
		}
		return in, false, fmt.Errorf("git hash-object: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	blob := strings.TrimSpace(string(out))
	out, err = run(c.dir, nil, "log", "--first-parent", "--diff-merges=first-parent", "--reverse",
		"--format=%H%x00%cI%x00%cn", "--find-object="+blob, c.id)
	if err != nil {
		return in, false, err
	}
	line, _, _ := strings.Cut(string(out), "\n")
	f := strings.Split(line, "\x00")
	if len(f) != 3 {
		return in, false, nil
	}
	t, err := time.Parse(time.RFC3339, f[1])
	if err != nil {
		return in, false, fmt.Errorf("git log: commit %s has date %q: %v", f[0], f[1], err)
	}
	return Introduced{Commit: f[0], Committed: t.UTC(), Committer: f[2]}, true, nil
}

// Drift is how a local branch stands against its last-fetched remote copy.
type Drift struct {
	Local, Remote string // full ref names
	Ahead, Behind int    // commits only the local branch has, and only the remote copy has
}

// RemoteDrift compares the commit, when it was opened by a local branch (refs/heads/<b>, or a
// short name Git resolves to one), with that branch's upstream, or refs/remotes/origin/<b> when it
// has none, as last fetched. It reads only the local repository, never the network. ok is false
// when the base is not a local branch, there is no remote copy, or the two are the same commit.
func (c *Commit) RemoteDrift() (d Drift, ok bool, err error) {
	out, err := run(c.dir, nil, "rev-parse", "--symbolic-full-name", c.ref)
	if err != nil {
		return d, false, nil // an expression, not a ref: nothing to compare
	}
	local := strings.TrimSpace(string(out))
	if !strings.HasPrefix(local, "refs/heads/") {
		return d, false, nil
	}
	out, err = run(c.dir, nil, "for-each-ref", "--format=%(upstream)", local)
	if err != nil {
		return d, false, err
	}
	remote := strings.TrimSpace(string(out))
	if remote == "" {
		remote = "refs/remotes/origin/" + strings.TrimPrefix(local, "refs/heads/")
	}
	out, err = run(c.dir, nil, "rev-parse", "--verify", "--quiet", remote+"^{commit}")
	if err != nil {
		return d, false, nil // never fetched, or no remote: nothing to compare
	}
	rid := strings.TrimSpace(string(out))
	if rid == c.id {
		return d, false, nil
	}
	out, err = run(c.dir, nil, "rev-list", "--left-right", "--count", c.id+"..."+rid)
	if err != nil {
		return d, false, err
	}
	f := strings.Fields(string(out))
	if len(f) != 2 {
		return d, false, fmt.Errorf("git rev-list --count: %q", out)
	}
	d = Drift{Local: local, Remote: remote}
	fmt.Sscan(f[0], &d.Ahead)
	fmt.Sscan(f[1], &d.Behind)
	return d, true, nil
}
