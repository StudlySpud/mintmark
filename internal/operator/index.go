package operator

import (
	"fmt"
	"os"
	"path"
	"path/filepath"

	"github.com/StudlySpud/mintmark/internal/index"
)

// IndexOptions are mintmark index's flags and folders.
type IndexOptions struct {
	Repo    string
	Folders []string
}

// Index runs mintmark index (F81): it rewrites the secrets index of each named folder from the
// files under it, creating it where there is none, or, with no folder, every index in the
// repository. It decrypts nothing, signs nothing and needs no key.
func Index(io *IO, o IndexOptions) int {
	repo, err := Repo(o.Repo)
	if err != nil {
		return report(io, err)
	}
	abs, err := evalAbs(repo)
	if err != nil {
		return report(io, CannotRun("cannot resolve %s", repo))
	}
	r, err := index.Load(repo)
	if err != nil {
		return report(io, CannotRun("cannot list the repository's files: %v", err))
	}
	var targets []string
	for _, f := range o.Folders {
		rel, err := repoRel(abs, f)
		if err != nil {
			return report(io, err)
		}
		if fi, err := os.Stat(filepath.Join(repo, filepath.FromSlash(rel))); err != nil || !fi.IsDir() {
			return report(io, CannotRun("%s is not a folder. Nothing was written.", f))
		}
		ix := index.FileName
		if rel != "." {
			ix = path.Join(rel, index.FileName)
		}
		targets = append(targets, ix)
	}
	if len(o.Folders) == 0 {
		targets = append(targets, r.Indexes...)
		if len(targets) == 0 {
			return report(io, CannotRun("the repository has no %s yet: name the folder that holds a host's secrets to create one,\nfor example mintmark index hosts/app-host-01", index.FileName))
		}
	}
	for _, t := range targets {
		r.AddIndex(t)
	}
	if inner, outer := index.Nested(r.Indexes); inner != "" {
		return report(io, Failed("%s is inside the folder of %s: an index's folder holds no other index, so each secret file\nhas one. Remove one of them. Nothing was written.", inner, outer))
	}
	for _, t := range targets {
		changed, err := r.Write(t)
		if err != nil {
			return report(io, Failed("%s: %v", t, err))
		}
		if changed {
			fmt.Fprintf(io.Stdout, "updated %s\n", t)
		} else {
			fmt.Fprintf(io.Stdout, "%s is up to date\n", t)
		}
	}
	return ExitOK
}
