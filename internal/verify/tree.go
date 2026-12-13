package verify

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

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

// loadWorkingTree walks root without following symlinks, skipping .git (research R9). Each
// regular file is read up to the secret-file bound plus one byte, enough to detect a SOPS file
// and to fail one that is too large (research R10).
func loadWorkingTree(root string) (*tree, error) {
	t := newTree()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		switch {
		case d.IsDir():
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		case d.Type()&fs.ModeSymlink != 0:
			t.add(&entry{path: rel, symlink: true})
			return nil
		case !d.Type().IsRegular():
			return nil
		}
		data, err := readBounded(p)
		if err != nil {
			return err
		}
		t.add(&entry{path: rel, data: data})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading the repository: %w", err)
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
