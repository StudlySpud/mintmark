package verify

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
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
	format  sopsfile.Format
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

func (t *tree) add(e *entry) {
	if e.data != nil {
		e.format = sopsfile.Detect(e.data)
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
	cmd := exec.Command("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--deduplicate")
	cmd.Dir = root
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("git is not installed: verify reads the files Git would commit")
		}
		return nil, fmt.Errorf("%s is not a Git checkout (verify reads the files Git would commit): %s",
			root, strings.TrimSpace(stderr.String()))
	}
	t := newTree()
	for _, rel := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if rel == "" {
			continue
		}
		p := filepath.Join(root, filepath.FromSlash(rel))
		fi, err := os.Lstat(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue // deleted from the working tree, not yet staged
		case err != nil:
			return nil, fmt.Errorf("reading %s: %w", rel, err)
		case fi.Mode()&fs.ModeSymlink != 0:
			t.add(&entry{path: rel, symlink: true})
		case fi.Mode().IsRegular():
			data, err := readBounded(p)
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", rel, err)
			}
			t.add(&entry{path: rel, data: data})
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
	var regular []gitread.File
	for _, f := range files {
		if f.Mode == gitread.Symlink {
			t.add(&entry{path: f.Path, symlink: true})
			continue
		}
		regular = append(regular, f)
	}
	err = c.ReadAll(regular, sopsfile.MaxFileSize, func(f gitread.File, data []byte) error {
		t.add(&entry{path: f.Path, data: data})
		return nil
	})
	if err != nil {
		return nil, err
	}
	t.sort()
	return t, nil
}

func readBounded(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, sopsfile.MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if data == nil {
		data = []byte{}
	}
	return data, nil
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
