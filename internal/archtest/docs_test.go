package archtest

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestDocs_VerifyBaseNamesRepository_F86: every runnable verify --base in the user-facing docs
// (a line in a fenced block other than a diagram, or a shell script) gives --repository, which verify requires with
// --base, so no documented command exits 2 (Phase 3 review M3).
func TestDocs_VerifyBaseNamesRepository_F86(t *testing.T) {
	var files []string
	for _, dir := range []string{"docs", "examples"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() && p == filepath.Join(root, "docs", "history") {
				return fs.SkipDir // the frozen record: not read by tests, and CI does not run them for it
			}
			if err == nil && !d.IsDir() && (strings.HasSuffix(p, ".md") || strings.HasSuffix(p, ".sh")) {
				rel, _ := filepath.Rel(root, p)
				files = append(files, rel)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	files = append(files, "README.md")
	checked := 0
	for _, rel := range files {
		script, fenced, diagram := strings.HasSuffix(rel, ".sh"), false, false
		for i, line := range strings.Split(readFile(t, rel), "\n") {
			if l := strings.TrimSpace(line); strings.HasPrefix(l, "```") {
				fenced, diagram = !fenced, !fenced && strings.HasPrefix(l, "```mermaid")
				continue
			}
			if diagram {
				continue
			}
			if (script || fenced) && strings.Contains(line, "mintmark verify") && strings.Contains(line, "--base") {
				checked++
				if !strings.Contains(line, "--repository") {
					t.Errorf("%s:%d: verify --base without --repository: %s", rel, i+1, strings.TrimSpace(line))
				}
			}
		}
	}
	if checked == 0 {
		t.Error("found no verify --base to check")
	}
}
