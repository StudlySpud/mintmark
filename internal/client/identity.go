package client

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/seal"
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
		// A receipt, or a minted-file seal, which keeps its receipt's identity (verify counts
		// both).
		var fields receipt.Fields
		switch {
		case strings.HasSuffix(rel, ".mint"):
			data, ok := readSmallFile(filepath.Join(root, filepath.FromSlash(rel)), receipt.MaxSize)
			if !ok {
				continue
			}
			rc, err := receipt.Parse(data)
			if err != nil {
				continue
			}
			fields = rc.Fields
		case strings.HasSuffix(rel, ".seal"):
			data, ok := readSmallFile(filepath.Join(root, filepath.FromSlash(rel)), seal.MaxSize)
			if !ok || !seal.IsMinted(data) {
				continue
			}
			m, err := seal.ParseMinted(data)
			if err != nil {
				continue
			}
			fields = m.Receipt()
		default:
			continue
		}
		if fields.MintedFor != host || !want[fields.Name] {
			continue
		}
		out = append(out, Holder{Name: fields.Name, Path: strings.TrimSuffix(strings.TrimSuffix(rel, ".mint"), ".seal")})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Path < out[j].Path
	})
	return out, nil
}

// readSmallFile reads a regular file of at most max bytes; anything else is skipped.
func readSmallFile(p string, max int64) ([]byte, bool) {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, false
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := readBounded(f, max)
	if err != nil {
		return nil, false
	}
	return data, true
}
