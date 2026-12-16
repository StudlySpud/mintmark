package operator

import (
	"fmt"
	"path"
	"strings"

	"github.com/StudlySpud/mintmark/internal/index"
)

// refreshIndexes keeps the secrets index current after a command changed secret files (F81):
// every existing index that owns one of changed is rewritten from the files, and each index in
// create is written, which makes it if it does not exist. It prints each index it changed.
func refreshIndexes(io *IO, repo string, changed, create []string) error {
	r, err := index.Load(repo)
	if err != nil {
		return fmt.Errorf("cannot list the repository's files for the secrets index: %v", err)
	}
	for _, c := range create {
		r.AddIndex(c)
	}
	var wrote []string
	for _, c := range create {
		ch, err := r.Write(c)
		if err != nil {
			return err
		}
		if ch {
			wrote = append(wrote, c)
		}
	}
	ch, err := r.Refresh(changed)
	if err != nil {
		return err
	}
	for _, p := range append(wrote, ch...) {
		fmt.Fprintf(io.Stdout, "updated %s\n", p)
	}
	return nil
}

// mirrorIndex is where a moved file's destination index goes when the destination has none: in
// the same place relative to the file as the source's index (research R6). It is "" when the
// source has no index, or the two paths do not end alike below it (an index at the repository's
// root would hold every other index, so none is made there).
func mirrorIndex(srcIndex, src, dst string) string {
	if srcIndex == "" {
		return ""
	}
	dir := index.Dir(srcIndex)
	suffix := src
	if dir != "" {
		suffix = strings.TrimPrefix(src, dir+"/")
	}
	if !strings.HasSuffix(dst, "/"+suffix) {
		return ""
	}
	return path.Join(strings.TrimSuffix(dst, "/"+suffix), index.FileName)
}

// indexesIn is the index files among a repository's files.
func indexesIn(files []string) []string {
	var ix []string
	for _, f := range files {
		if path.Base(f) == index.FileName {
			ix = append(ix, f)
		}
	}
	return ix
}
