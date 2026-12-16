package client

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/index"
	"github.com/StudlySpud/mintmark/internal/seal"
)

// tmpMark is in every temporary file's name: .<name>.mintmark-tmp-<random> (research R5).
const tmpMark = ".mintmark-tmp-"

// Exists is the refusal to overwrite secret files without --replace (F52).
type Exists struct{ Paths []string }

func (e *Exists) Error() string {
	return "already exists: " + strings.Join(e.Paths, ", ")
}

// injectAfterTemp, when set by a test, runs after the i-th temporary file is written; an error
// from it stands for a crash or a full disk at that point. injectBeforeRename runs before the
// i-th rename (counting from 1); an error from it stands for that rename failing.
var injectAfterTemp, injectBeforeRename func(i int) error

// Incomplete is a write that failed after some files were already renamed into place: Placed
// names those paths, and Files the minted files they belong to (phase 3 review M2).
type Incomplete struct {
	Files  []Written
	Placed []string
	Err    error
}

func (e *Incomplete) Error() string {
	return fmt.Sprintf("%v; already in place: %s", e.Err, strings.Join(e.Placed, ", "))
}

// leftoverAge is how old a temporary file must be before a later write removes it as the
// leftover of an interrupted run, so two mints into one folder at once do not remove each
// other's (phase 3 review L4).
const leftoverAge = time.Minute

// Written is one minted file as written.
type Written struct {
	MintedFile
	Replaced bool // a file was at its path before
}

// WriteMinted writes a checked mint response into root, all or nothing as far as a filesystem
// allows (research R5): leftovers of an interrupted earlier run in the target folders are
// removed; every file and receipt goes to a temporary name beside its target and is synced;
// only when all are written are they renamed into place, receipts first. A failure before the
// first rename removes the temporary files. Without replace, a target that already exists is
// an *Exists and nothing is written.
func WriteMinted(root string, files []MintedFile, replace bool) ([]Written, error) {
	out := make([]Written, len(files))
	var exists []string
	for i, f := range files {
		out[i].MintedFile = f
		for _, p := range []string{f.Path, f.ReceiptPath} {
			if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p))); err == nil {
				out[i].Replaced = true
				if !replace && p == f.Path {
					exists = append(exists, p)
				}
			}
		}
	}
	if len(exists) > 0 {
		return nil, &Exists{Paths: exists}
	}
	dirs := map[string]bool{}
	for _, f := range files {
		dirs[filepath.Join(root, filepath.FromSlash(path.Dir(f.Path)))] = true
	}
	for d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("cannot create %s: %v", d, err)
		}
		removeLeftovers(d)
	}

	type pending struct{ tmp, final string }
	var temps []pending
	cleanup := func() {
		for _, p := range temps {
			os.Remove(p.tmp)
		}
	}
	n := 0
	write := func(rel string, data []byte) error {
		final := filepath.Join(root, filepath.FromSlash(rel))
		tmp, err := writeTemp(final, []byte(data))
		if err != nil {
			return fmt.Errorf("cannot write %s: %v", rel, err)
		}
		temps = append(temps, pending{tmp, final})
		n++
		if injectAfterTemp != nil {
			return injectAfterTemp(n)
		}
		return nil
	}
	for _, f := range files {
		if err := write(f.ReceiptPath, []byte(f.Receipt)); err != nil {
			cleanup()
			return nil, err
		}
		if err := write(f.Path, []byte(f.File)); err != nil {
			cleanup()
			return nil, err
		}
	}
	// Receipts were queued first in each pair; rename every receipt, then every file.
	renamed := make([]bool, len(temps))
	k := 0
	for pass := 0; pass < 2; pass++ {
		for i, p := range temps {
			if i%2 != pass {
				continue
			}
			k++
			var err error
			if injectBeforeRename != nil {
				err = injectBeforeRename(k)
			}
			if err == nil {
				err = os.Rename(p.tmp, p.final)
			}
			if err != nil {
				rel, rerr := filepath.Rel(root, temps[i].final)
				if rerr != nil {
					rel = temps[i].final
				}
				return nil, incomplete(out, filepath.ToSlash(rel), renamed, func(j int) string { return temps[j].tmp }, err)
			}
			renamed[i] = true
		}
	}
	// A replaced file the operator had vouched for keeps no minted-file seal beside its new
	// receipt: a file has one or the other (check 1; #28). Removing it can fail only as a write
	// can, and verify then names the file.
	for _, f := range files {
		sp := filepath.Join(root, filepath.FromSlash(f.Path)) + ".seal"
		if data, err := readSmall(sp); err == nil && seal.IsMinted(data) {
			os.Remove(sp)
		}
	}
	for d := range dirs {
		syncDir(d)
	}
	return out, nil
}

// readSmall reads a file of at most a seal's size; larger is an error.
func readSmall(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBounded(f, seal.MaxSize)
}

// incomplete removes the temporary files not yet renamed and reports which files are in place:
// an *Incomplete, or a plain error when none is (the first rename failed, so nothing was written).
func incomplete(out []Written, failed string, renamed []bool, tmp func(int) string, err error) error {
	e := &Incomplete{Err: fmt.Errorf("cannot rename into %s: %v", failed, err)}
	for i := range renamed {
		if !renamed[i] {
			os.Remove(tmp(i))
		}
	}
	for j, w := range out {
		r, f := renamed[2*j], renamed[2*j+1]
		if r {
			e.Placed = append(e.Placed, w.ReceiptPath)
		}
		if f {
			e.Placed = append(e.Placed, w.Path)
		}
		if r || f {
			e.Files = append(e.Files, w)
		}
	}
	if len(e.Placed) == 0 {
		return e.Err
	}
	return e
}

// writeTemp writes data to a new temporary file beside final, mode 0644, synced.
func writeTemp(final string, data []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(final), "."+filepath.Base(final)+tmpMark+"*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	fail := func(err error) (string, error) {
		f.Close()
		os.Remove(name)
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Chmod(0o644); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// removeLeftovers removes temporary files an interrupted mint left in dir: those older than
// leftoverAge, so a mint running at the same moment keeps its own.
func removeLeftovers(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), ".") || !strings.Contains(e.Name(), tmpMark) || !e.Type().IsRegular() {
			continue
		}
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) >= leftoverAge {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// UpdateIndex keeps the secrets index current after a mint (F81, research R6): every index
// that owns a written path is rewritten; a path no index owns gets one, in the folder folder
// names (from the policy's path template, read only when needed). It returns the indexes it
// changed or made, and "" for folder when none can be made (the template puts services at the
// repository's root).
func UpdateIndex(root string, paths []string, folder func() (string, error)) ([]string, error) {
	r, err := index.Load(root)
	if err != nil {
		return nil, fmt.Errorf("cannot list the checkout's files for the secrets index: %v", err)
	}
	var create []string
	for _, p := range paths {
		if index.Owner(p, r.Indexes) != "" {
			continue
		}
		d, err := folder()
		if err != nil {
			return nil, err
		}
		if d == "" {
			continue
		}
		ix := d + "/" + index.FileName
		if !strings.HasPrefix(p, d+"/") {
			return nil, fmt.Errorf("%s is not under %s, where the path template puts this host's services", p, d)
		}
		if !contains(create, ix) {
			create = append(create, ix)
		}
	}
	var changed []string
	for _, ix := range create {
		r.AddIndex(ix)
	}
	for _, ix := range create {
		ch, err := r.Write(ix)
		if err != nil {
			return changed, err
		}
		if ch {
			changed = append(changed, ix)
		}
	}
	ch, err := r.Refresh(paths)
	changed = append(changed, ch...)
	return changed, err
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// errNoHost is TemplateFolder's refusal when the template names no folder for a host.
var errNoHost = errors.New("the path template has no folder for the host")

// TemplateFolder is the folder a host's services sit in under a path template with {host}
// already filled in, as GET /v1/hosts gives it (research R6): the folders before the {service}
// segment or, where {service} comes before the host's own segment, the folders up to that
// segment, matched whole. It is "" when that is the repository's root.
func TemplateFolder(template, host, service string) (string, error) {
	segs := strings.Split(template, "/")
	si := -1
	for i, s := range segs {
		if strings.Contains(s, "{service}") {
			si = i
			break
		}
	}
	if si < 0 {
		return "", errNoHost
	}
	hi := -1
	for i := si + 1; i < len(segs)-1; i++ {
		if segs[i] == host {
			hi = i
			break
		}
	}
	end := si
	if hi > si {
		end = hi + 1
	}
	folder := strings.ReplaceAll(strings.Join(segs[:end], "/"), "{service}", service)
	if strings.Contains(folder, "{") {
		return "", errNoHost
	}
	return folder, nil
}
