package archtest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExamples_IntegrationFilesSayWhereTheyGo: every file in examples/integration/ opens with a
// comment saying where it goes and what to change, and the folder's README lists it; the
// pre-commit hook judges the staged content.
func TestExamples_IntegrationFilesSayWhereTheyGo(t *testing.T) {
	dir := filepath.Join(root, "examples", "integration")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	readme := readFile(t, "examples/integration/README.md")
	n := 0
	for _, e := range entries {
		if e.IsDir() || e.Name() == "README.md" {
			continue
		}
		n++
		rel := "examples/integration/" + e.Name()
		head := readFile(t, rel)
		if i := strings.Index(head, "\n\n"); i > 0 {
			head = head[:i]
		}
		if !strings.Contains(head, "Change") || !(strings.Contains(head, "Goes to") || strings.Contains(head, "Goes on") || strings.Contains(head, "for a resource sync")) {
			t.Errorf("%s: its opening comment must say where it goes and what to change", rel)
		}
		if !strings.Contains(readme, "]("+e.Name()+")") {
			t.Errorf("examples/integration/README.md does not list %s", e.Name())
		}
	}
	if n < 7 {
		t.Errorf("examples/integration/ has %d files, want the CI workflow, CODEOWNERS, .gitattributes, .gitignore, Komodo stack, deploy script and pre-commit hook", n)
	}
	if !strings.Contains(readFile(t, "examples/integration/pre-commit"), "mintmark verify --staged") {
		t.Error("the pre-commit hook must run mintmark verify --staged")
	}
}
