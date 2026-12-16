package client

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/receipt"
)

// Holder is a secret file in the checkout whose receipt has a given identity: the host it was
// minted for and its name (#41).
type Holder struct {
	Name string
	Path string // the secret file, repository-relative, forward slashes
}

// Holders finds, among the receipts in the checkout at root (the files Git would commit, as
// verify reads them), every one minted for host whose name is in names. A receipt that cannot be
// read or parsed is skipped: verify reports it, and this is only an early, convenience check
// before anything is sent to the minter. The result is sorted by name, then path.
func Holders(root, host string, names []string) ([]Holder, error) {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	rels, err := gitread.WorkingFiles(root)
	if err != nil {
		return nil, err
	}
	var out []Holder
	for _, rel := range rels {
		if !strings.HasSuffix(rel, ".mint") {
			continue
		}
		data, ok := readReceipt(filepath.Join(root, filepath.FromSlash(rel)))
		if !ok {
			continue
		}
		rc, err := receipt.Parse(data)
		if err != nil || rc.MintedFor != host || !want[rc.Name] {
			continue
		}
		out = append(out, Holder{Name: rc.Name, Path: strings.TrimSuffix(rel, ".mint")})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Path < out[j].Path
	})
	return out, nil
}

// readReceipt reads a regular file of at most receipt.MaxSize bytes; anything else is skipped.
func readReceipt(p string) ([]byte, bool) {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > receipt.MaxSize {
		return nil, false
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, receipt.MaxSize+1))
	if err != nil || len(data) > receipt.MaxSize {
		return nil, false
	}
	return data, true
}
