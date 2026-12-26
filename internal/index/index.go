// Package index reads, computes and writes the secrets index, mintmark.index (product spec F81,
// milestone 6 contract index-format.md): one line per secret file under the index's folder, its
// path relative to that folder and its content hash, sorted. It is derived and unsigned: verify
// checks it (check 11) and mintmark index rewrites it.
package index

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
)

// FileName is the index's name in its folder.
const FileName = "mintmark.index"

// MaxSize bounds an index.
const MaxSize = 1 << 20

// Line is one secret file in an index.
type Line struct {
	Path string // relative to the index's folder, forward slashes
	Hash string // 64 lowercase hex
}

// Hash is a secret file's content hash as the index records it, the same hash its receipt or
// seal holds: for a file named as dotenv (.env.sops, *.env.sops), F65's hash of its lines other
// than recipients; for any other SOPS file, the SHA-256 of the whole file (F72).
func Hash(p string, data []byte) (string, error) {
	if sopsfile.FormatFor(p) == sopsfile.FormatDotenv {
		f, err := sopsfile.ParseSealed(p, data)
		if err != nil {
			return "", err
		}
		return f.ContentHash, nil
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// Dir is the folder that holds the index at indexPath ("" for the repository root).
func Dir(indexPath string) string {
	d := path.Dir(indexPath)
	if d == "." {
		return ""
	}
	return d
}

// under reports whether p is in folder dir ("" being the root), at any depth.
func under(p, dir string) bool {
	return dir == "" || strings.HasPrefix(p, dir+"/")
}

// Rel is p relative to dir.
func rel(p, dir string) string {
	if dir == "" {
		return p
	}
	return strings.TrimPrefix(p, dir+"/")
}

// Owner returns the index that a file at p belongs to: the one in its nearest ancestor folder,
// among indexes (repository paths of index files); "" when none (research R6).
func Owner(p string, indexes []string) string {
	best, bestLen := "", -1
	for _, ix := range indexes {
		d := Dir(ix)
		if under(p, d) && len(d) > bestLen {
			best, bestLen = ix, len(d)
		}
	}
	return best
}

// Nested returns, for indexes, the first one inside another's folder and that other, or "", "".
func Nested(indexes []string) (inner, outer string) {
	s := append([]string{}, indexes...)
	sort.Strings(s)
	for _, a := range s {
		for _, b := range s {
			if a != b && under(a, Dir(b)) {
				return a, b
			}
		}
	}
	return "", ""
}

// validPath: a relative path of printable ASCII other than space and backslash, with no empty,
// "." or ".." segment.
func validPath(p string) bool {
	if p == "" || len(p) > 4096 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c <= ' ' || c > '~' || c == '\\' {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func validHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for _, c := range h {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Parse reads an index strictly: each line a path, one space, a content hash, LF; paths sorted
// bytewise and unique; nothing else, an empty file being empty. Errors name the line.
func Parse(data []byte) ([]Line, error) {
	if len(data) > MaxSize {
		return nil, errors.New("is larger than 1 MiB")
	}
	if len(data) == 0 {
		return nil, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, errors.New("does not end with a line feed")
	}
	var lines []Line
	for n, l := range strings.Split(string(data[:len(data)-1]), "\n") {
		p, h, ok := strings.Cut(l, " ")
		switch {
		case strings.Contains(l, "\r"):
			return nil, fmt.Errorf("line %d holds a carriage return", n+1)
		case !ok || !validPath(p) || !validHash(h):
			return nil, fmt.Errorf("line %d is not a path, one space and a 64-character lowercase hex hash", n+1)
		case len(lines) > 0 && p <= lines[len(lines)-1].Path:
			return nil, fmt.Errorf("line %d is out of order or repeats a path: lines are sorted by path", n+1)
		}
		lines = append(lines, Line{Path: p, Hash: h})
	}
	return lines, nil
}

// Format writes lines as an index, sorting them.
func Format(lines []Line) []byte {
	s := append([]Line{}, lines...)
	sort.Slice(s, func(i, j int) bool { return s[i].Path < s[j].Path })
	var b bytes.Buffer
	for _, l := range s {
		b.WriteString(l.Path + " " + l.Hash + "\n")
	}
	return b.Bytes()
}

// File is a secret file of the repository: its path and bytes.
type File struct {
	Path string
	Data []byte
}

// Listable reports whether the index at indexPath can list the secret file at p: its path
// below the index's folder is one Parse accepts.
func Listable(p, indexPath string) bool {
	return validPath(rel(p, Dir(indexPath)))
}

// PathError is a secret file whose path an index cannot list: Build refuses it rather than
// write a line Parse would reject (N3).
type PathError struct{ Path string }

func (e *PathError) Error() string {
	return e.Path + ": its path holds a space, a backslash, a control character or a non-ASCII character,\n" +
		"which a secrets index cannot list. Rename it using letters, digits and . _ - /"
}

// Build is the index of folder dir ("" for the root) for the repository's secret files files.
// A file whose path the index cannot hold is a *PathError.
func Build(dir string, files []File) ([]Line, error) {
	var lines []Line
	for _, f := range files {
		if !under(f.Path, dir) {
			continue
		}
		if !validPath(rel(f.Path, dir)) {
			return nil, &PathError{Path: f.Path}
		}
		h, err := Hash(f.Path, f.Data)
		if err != nil {
			return nil, err
		}
		lines = append(lines, Line{Path: rel(f.Path, dir), Hash: h})
	}
	sort.Slice(lines, func(i, j int) bool { return lines[i].Path < lines[j].Path })
	return lines, nil
}

// Diff lists how have differs from want, one problem each, by path: missing, not a secret file,
// or a stale hash.
func Diff(want, have []Line) []string {
	w, h := map[string]string{}, map[string]string{}
	for _, l := range want {
		w[l.Path] = l.Hash
	}
	for _, l := range have {
		h[l.Path] = l.Hash
	}
	var probs []string
	for _, l := range want {
		if got, ok := h[l.Path]; !ok {
			probs = append(probs, l.Path+": missing from the index")
		} else if got != l.Hash {
			probs = append(probs, l.Path+": the index has an old content hash")
		}
	}
	for _, l := range have {
		if _, ok := w[l.Path]; !ok {
			probs = append(probs, l.Path+": listed, but no such secret file")
		}
	}
	sort.Strings(probs)
	return probs
}

// Repo is a checkout's secret files and indexes, as Git would commit them (F14): tracked files
// and untracked ones not ignored, read from the working tree; deleted and symlinked files are
// left out.
type Repo struct {
	Root    string
	Files   []File   // SOPS files, by path
	Indexes []string // index files' paths
}

// Load lists root's secret files and indexes.
func Load(root string) (*Repo, error) {
	paths, err := gitread.WorkingFiles(root)
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	r := &Repo{Root: root}
	for _, p := range paths {
		abs := filepath.Join(root, filepath.FromSlash(p))
		fi, err := os.Lstat(abs)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if path.Base(p) == FileName {
			r.Indexes = append(r.Indexes, p)
			continue
		}
		if fi.Size() > sopsfile.MaxFileSize {
			continue
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return nil, fmt.Errorf("cannot read %s", p)
		}
		if sopsfile.Detect(data) != sopsfile.NotSOPS {
			r.Files = append(r.Files, File{Path: p, Data: data})
		}
	}
	return r, nil
}

// AddIndex records an index path the repository does not list yet (a new one).
func (r *Repo) AddIndex(p string) {
	for _, ix := range r.Indexes {
		if ix == p {
			return
		}
	}
	r.Indexes = append(r.Indexes, p)
	sort.Strings(r.Indexes)
}

// Write rewrites the index at indexPath from the files, atomically, and reports whether its
// content changed. Nested indexes are refused.
func (r *Repo) Write(indexPath string) (bool, error) {
	if path.Base(indexPath) != FileName || !validPath(indexPath) {
		return false, fmt.Errorf("%s is not a path to a %s", indexPath, FileName)
	}
	r.AddIndex(indexPath)
	if inner, outer := Nested(r.Indexes); inner != "" {
		return false, fmt.Errorf("%s is inside the folder of %s: an index's folder holds no other index", inner, outer)
	}
	lines, err := Build(Dir(indexPath), r.Files)
	if err != nil {
		return false, err
	}
	data := Format(lines)
	abs := filepath.Join(r.Root, filepath.FromSlash(indexPath))
	old, err := readExisting(abs)
	if err != nil {
		return false, fmt.Errorf("%s %v", indexPath, err)
	}
	if old != nil && bytes.Equal(old, data) {
		return false, nil
	}
	if _, err := Parse(data); err != nil { // an index nothing could read would fail every verify
		return false, fmt.Errorf("%s was not written: the new index %v", indexPath, err)
	}
	return true, writeAtomic(abs, data)
}

// Refresh rewrites every existing index that owns one of paths, and returns those it changed.
func (r *Repo) Refresh(paths []string) ([]string, error) {
	owners := map[string]bool{}
	for _, p := range paths {
		if o := Owner(p, r.Indexes); o != "" {
			owners[o] = true
		}
	}
	var changed []string
	for _, o := range sortedKeys(owners) {
		ch, err := r.Write(o)
		if err != nil {
			return changed, err
		}
		if ch {
			changed = append(changed, o)
		}
	}
	return changed, nil
}

func sortedKeys(m map[string]bool) []string {
	var s []string
	for k := range m {
		s = append(s, k)
	}
	sort.Strings(s)
	return s
}

// readExisting reads the index at abs, nil if there is none. It refuses anything but a regular
// file (a symlink, a FIFO, a device) and reads at most MaxSize+1 bytes, so a hostile checkout
// cannot make it hang or exhaust memory.
func readExisting(abs string) ([]byte, error) {
	fi, err := os.Lstat(abs)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot be read: %v", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("is not a regular file (a symlink or a special file): remove it, then run mintmark index again")
	}
	f, err := os.Open(abs)
	if err != nil {
		return nil, fmt.Errorf("cannot be read: %v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("cannot be read: %v", err)
	}
	if len(data) == 0 {
		return []byte{}, nil
	}
	return data, nil
}

// writeAtomic writes data to a temporary file beside p, syncs it and renames it into place. A new
// index has mode 0644; an existing one keeps its mode, so a shared checkout stays writable.
func writeAtomic(p string, data []byte) error {
	mode := os.FileMode(0o644)
	if fi, err := os.Lstat(p); err == nil {
		mode = fi.Mode().Perm()
	}
	f, err := os.CreateTemp(filepath.Dir(p), "."+FileName+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
