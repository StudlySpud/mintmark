package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// docReaders are the tests in the test files of dir that read one of the repository's documents:
// those with a call that joins or opens a path out of the package, "..", to a document, and those
// that use a function, variable or constant of the package that has one.
func docReaders(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	isDoc := regexp.MustCompile(`(^|/)(docs|skills)(/|$)|\.md$`)
	uses, reads := map[string][]string{}, map[string]bool{}
	for _, p := range files {
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			names := []string{}
			switch d := d.(type) {
			case *ast.FuncDecl:
				names = append(names, d.Name.Name)
			case *ast.GenDecl:
				for _, s := range d.Specs {
					if v, ok := s.(*ast.ValueSpec); ok {
						for _, n := range v.Names {
							names = append(names, n.Name)
						}
					}
				}
			}
			var idents []string
			found := false
			ast.Inspect(d, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.Ident:
					idents = append(idents, n.Name)
				case *ast.BasicLit:
					// "../../docs/x.md"
					if v, err := strconv.Unquote(n.Value); err == nil && strings.HasPrefix(v, "../") && isDoc.MatchString(v) {
						found = true
					}
				case *ast.CallExpr:
					// filepath.Join(x, "..", "docs", "x.md")
					up, doc := false, false
					for _, a := range n.Args {
						if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.STRING {
							v, _ := strconv.Unquote(lit.Value)
							up = up || v == ".." || strings.HasPrefix(v, "../")
							doc = doc || isDoc.MatchString(v)
						}
					}
					found = found || up && doc
				}
				return true
			})
			for _, n := range names {
				uses[n] = append(uses[n], idents...)
				reads[n] = reads[n] || found
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for n, idents := range uses {
			if !reads[n] && slices.ContainsFunc(idents, func(i string) bool { return reads[i] }) {
				reads[n], changed = true, true
			}
		}
	}
	var tests []string
	for n, r := range reads {
		if r && strings.HasPrefix(n, "Test") {
			tests = append(tests, n)
		}
	}
	slices.Sort(tests)
	return tests
}

// TestDocTests_ListsEveryTestThatReadsADocument_FR012: scripts/doc-tests.sh, all that CI runs for a
// change to documents only, names exactly the tests that read one.
func TestDocTests_ListsEveryTestThatReadsADocument_FR012(t *testing.T) {
	listed := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^\./(\S+) (\S+)$`).FindAllStringSubmatch(readFile(t, "scripts/doc-tests.sh"), -1) {
		listed[m[1]] = m[2]
	}
	if listed["internal/archtest"] != "all" {
		t.Error("scripts/doc-tests.sh does not run all of internal/archtest")
	}
	// The one group it skips there reads no document.
	if s := readFile(t, "scripts/doc-tests.sh"); strings.Count(s, "-skip") != 1 || !strings.Contains(s, "-skip '^TestAction_')") {
		t.Error("scripts/doc-tests.sh skips something other than TestAction_")
	}
	doc := regexp.MustCompile(`"(docs|skills)/|\.md"`)
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range files {
		if b := readFile(t, "internal/archtest/"+p); strings.Contains(b, "\nfunc TestAction_") && doc.MatchString(b) {
			t.Errorf("internal/archtest/%s has TestAction_ tests, which scripts/doc-tests.sh skips, and names a document", p)
		}
	}
	found := 0
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return err
			}
			pkg, _ := filepath.Rel(root, p)
			tests := docReaders(t, p)
			found += len(tests)
			if listed[pkg] == "all" {
				return nil
			}
			if got := strings.Join(strings.FieldsFunc(listed[pkg], func(r rune) bool { return r == '|' }), "|"); got != strings.Join(tests, "|") {
				t.Errorf("./%s: scripts/doc-tests.sh lists %q; the tests that read a document are %q", pkg, got, strings.Join(tests, "|"))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for pkg := range listed {
		if _, err := os.Stat(filepath.Join(root, pkg)); err != nil {
			t.Errorf("scripts/doc-tests.sh lists ./%s, which does not exist", pkg)
		}
	}
	if found == 0 {
		t.Error("found no test that reads a document: this test is not reading them")
	}
}

// TestWorkflows_DocsOnlyRunsDocTests_FR011: in CI's test job each step that tests runs either for a
// change to documents only or for everything else, on exactly opposite conditions, so one of the
// two always runs, and the whole suite whenever the changes job did not say otherwise.
func TestWorkflows_DocsOnlyRunsDocTests_FR011(t *testing.T) {
	var wf struct {
		Jobs map[string]struct {
			Steps []struct{ Name, If, Run string } `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, ".github/workflows/ci.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	const (
		docs = "${{ needs.changes.result == 'success' && needs.changes.outputs.code != 'true' }}"
		full = "${{ needs.changes.result != 'success' || needs.changes.outputs.code == 'true' }}"
	)
	want := map[string]string{
		"scripts/doc-tests.sh":           docs,
		"go test -race -count=1 ./...":   full,
		"TestServe_6_3_AuditFileFatal":   full,
		"apparmor_restrict_unprivileged": full,
		"scripts/install-tools.sh":       "",
	}
	for run, cond := range want {
		n := 0
		for _, st := range wf.Jobs["test"].Steps {
			if strings.Contains(st.Run, run) {
				n++
				if st.If != cond {
					t.Errorf("job test, step %q runs if %q, want %q", st.Name, st.If, cond)
				}
			}
		}
		if n != 1 {
			t.Errorf("job test has %d steps that run %q, want one", n, run)
		}
	}
}
