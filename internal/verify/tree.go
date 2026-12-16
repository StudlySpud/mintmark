package verify

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
)

// entry is one file of a tree.
type entry struct {
	path    string // repository-relative, forward slashes
	data    []byte // nil for a symlink; at most sopsfile.MaxFileSize+1 bytes
	symlink bool
	target  string // a symlink's target, never followed
	format  sopsfile.Format
}

// same reports whether two entries hold the same thing: the same kind, and the same target or
// the same bytes as far as they were read.
func (e *entry) same(o *entry) bool {
	return e.symlink == o.symlink && e.target == o.target && bytes.Equal(e.data, o.data)
}

// tree is every file on one side of a comparison: the working tree or, in CI mode, the base
// commit (data-model.md Tree).
type tree struct {
	files map[string]*entry
	paths []string // sorted
}

func newTree() *tree {
	return &tree{files: map[string]*entry{}}
}

// add records a file. A regular file's format is detected from its content, head and tail.
func (t *tree) add(e *entry, ct gitread.Content) {
	if !e.symlink {
		e.data = ct.Head
		if e.data == nil {
			e.data = []byte{}
		}
		e.format = sopsfile.DetectParts(ct.Head, ct.Tail, ct.Gap)
	}
	t.files[e.path] = e
	t.paths = append(t.paths, e.path)
}

func (t *tree) sort() {
	sort.Strings(t.paths)
}

// get returns the regular file at p, or nil.
func (t *tree) get(p string) *entry {
	if e := t.files[p]; e != nil && !e.symlink {
		return e
	}
	return nil
}

// loadWorkingTree reads the files Git would commit: tracked files and untracked files that are
// not ignored, from the working tree (F14, research R9). Symlinks are recorded, never followed.
// Each regular file is read up to the secret-file bound plus one byte, enough to detect a SOPS
// file and to fail one that is too large (research R10).
func loadWorkingTree(root string) (*tree, error) {
	rels, err := gitread.WorkingFiles(root)
	if err != nil {
		var gerr *gitread.Error
		if errors.As(err, &gerr) {
			return nil, err
		}
		return nil, fmt.Errorf("%s is not a Git checkout (verify reads the files Git would commit): %v", root, err)
	}
	t := newTree()
	for _, rel := range rels {
		p := filepath.Join(root, filepath.FromSlash(rel))
		fi, err := os.Lstat(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue // deleted from the working tree, not yet staged
		case err != nil:
			return nil, fmt.Errorf("reading %s: %w", rel, err)
		case fi.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", rel, err)
			}
			t.add(&entry{path: rel, symlink: true, target: filepath.ToSlash(target)}, gitread.Content{})
		case fi.Mode().IsRegular():
			ct, err := readBounded(p, fi.Size())
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", rel, err)
			}
			t.add(&entry{path: rel}, ct)
		}
		// Anything else (a submodule's directory) is not a file of this repository.
	}
	t.sort()
	return t, nil
}

// loadCommitTree reads every file of a commit, the base of a CI-mode run, with the same bound as
// the working tree (research R8).
func loadCommitTree(c *gitread.Commit) (*tree, error) {
	files, err := c.Files()
	if err != nil {
		return nil, err
	}
	t := newTree()
	// A symlink's blob is its target.
	err = c.ReadAll(files, sopsfile.MaxFileSize, func(f gitread.File, ct gitread.Content) error {
		if f.Mode == gitread.Symlink {
			t.add(&entry{path: f.Path, symlink: true, target: string(ct.Head)}, gitread.Content{})
			return nil
		}
		t.add(&entry{path: f.Path}, ct)
		return nil
	})
	if err != nil {
		return nil, err
	}
	t.sort()
	return t, nil
}

// loadStagedTree reads every file in Git's index from the object store, with the same bound as
// the working tree (verify --staged, issue #11). The working tree is never read.
func loadStagedTree(root string) (*tree, error) {
	files, err := gitread.StagedFiles(root)
	if err != nil {
		return nil, err
	}
	t := newTree()
	err = gitread.ReadStaged(root, files, sopsfile.MaxFileSize, func(f gitread.File, ct gitread.Content) error {
		if f.Mode == gitread.Symlink {
			t.add(&entry{path: f.Path, symlink: true, target: string(ct.Head)}, gitread.Content{})
			return nil
		}
		t.add(&entry{path: f.Path}, ct)
		return nil
	})
	if err != nil {
		return nil, err
	}
	t.sort()
	return t, nil
}

// readWorkFile reads a file of the change being checked: from the working tree as readTrustFile
// does, or with --staged from the index. A file that is not there is fs.ErrNotExist either way.
func readWorkFile(root string, staged *tree, rel string, limit int64) ([]byte, error) {
	if staged == nil {
		return readTrustFile(root, rel, limit)
	}
	e := staged.files[rel]
	switch {
	case e == nil:
		return nil, fmt.Errorf("%s is not in the index: %w", rel, fs.ErrNotExist)
	case e.symlink:
		return nil, fmt.Errorf("%s is a symbolic link; it must be a regular file", rel)
	case int64(len(e.data)) > limit:
		return nil, fmt.Errorf("%s is larger than %d KiB", rel, limit>>10)
	}
	return e.data, nil
}

// readBounded reads a working-tree file as ReadAll reads one from Git: its first
// sopsfile.MaxFileSize+1 bytes at most and, for a longer file, its last sopsfile.MaxFileSize bytes.
func readBounded(p string, size int64) (gitread.Content, error) {
	var ct gitread.Content
	f, err := os.Open(p)
	if err != nil {
		return ct, err
	}
	defer f.Close()
	if ct.Head, err = io.ReadAll(io.LimitReader(f, sopsfile.MaxFileSize+1)); err != nil {
		return ct, err
	}
	head := int64(len(ct.Head))
	if head <= sopsfile.MaxFileSize || size <= head {
		return ct, nil
	}
	rest := size - head
	n := min(rest, sopsfile.MaxFileSize)
	ct.Tail, ct.Gap = make([]byte, n), rest > n
	if _, err := f.ReadAt(ct.Tail, size-n); err != nil {
		return ct, err
	}
	return ct, nil
}

// readTrustFile reads a trust file inside the repository, refusing a symlink: the verifier
// must see the bytes Git stores (research R9).
func readTrustFile(root, rel string, limit int64) ([]byte, error) {
	p := filepath.Join(root, filepath.FromSlash(rel))
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a symbolic link; it must be a regular file", rel)
	}
	return readLimited(p, limit, rel)
}

func readLimited(p string, limit int64, name string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d KiB", name, limit>>10)
	}
	return data, nil
}

// cleanPath checks a path argument: relative, inside the repository, and existing.
func cleanPath(root, arg string) (string, error) {
	if arg == "" || filepath.IsAbs(arg) {
		return "", fmt.Errorf("path %q must be relative to the repository root", arg)
	}
	p := path.Clean(filepath.ToSlash(arg))
	if p == ".." || strings.HasPrefix(p, "../") {
		return "", fmt.Errorf("path %q is outside the repository", arg)
	}
	if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p))); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("path %q does not exist", arg)
		}
		return "", err
	}
	return p, nil
}
