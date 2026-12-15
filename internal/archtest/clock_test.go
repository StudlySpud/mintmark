package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// fakeClockUses returns the positions in src where a selector names clock.Fake or
// clock.NewFake, for any import name of internal/clock, and any dot import of internal/clock
// (which would let Fake and NewFake be named bare).
func fakeClockUses(fset *token.FileSet, f *ast.File) []token.Position {
	names := map[string]bool{}
	var out []token.Position
	for _, imp := range f.Imports {
		if strings.HasSuffix(strings.Trim(imp.Path.Value, `"`), "/internal/clock") {
			n := "clock"
			if imp.Name != nil {
				n = imp.Name.Name
			}
			if n == "." {
				out = append(out, fset.Position(imp.Pos()))
				continue
			}
			names[n] = true
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && names[id.Name] && (sel.Sel.Name == "Fake" || sel.Sel.Name == "NewFake") {
			out = append(out, fset.Position(sel.Pos()))
		}
		return true
	})
	return out
}

// TestFakeClockOnlyInTests: product code never uses the fake clock, so the minter always runs on
// the system clock (milestone 5 research, task T004). internal/clock itself defines it.
func TestFakeClockOnlyInTests(t *testing.T) {
	fset := token.NewFileSet()
	for _, p := range productFiles(t) {
		if filepath.ToSlash(filepath.Dir(rel(p))) == "internal/clock" {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, pos := range fakeClockUses(fset, f) {
			t.Errorf("%s: product code uses the fake clock", pos)
		}
	}
}

// TestFakeClockOnlyInTestsIsLive: the scan finds a use when one is there, under any import
// name, and refuses a dot import (phase 1 review L1). TestFakeClockOnlyInTests skips only
// internal/clock itself, compared by its path from the repository root, not any folder named
// clock.
func TestFakeClockOnlyInTestsIsLive(t *testing.T) {
	for _, c := range []struct {
		src  string
		want int
	}{
		{"package x\nimport c \"github.com/StudlySpud/mintmark/internal/clock\"\nvar k = c.NewFake\nvar _ *c.Fake", 2},
		{"package x\nimport . \"github.com/StudlySpud/mintmark/internal/clock\"\nvar k = NewFake", 1},
		{"package x\nimport \"github.com/StudlySpud/mintmark/internal/clock\"\nvar k = clock.Real{}", 0},
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", c.src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(fakeClockUses(fset, f)); n != c.want {
			t.Errorf("found %d uses in %q, want %d", n, c.src, c.want)
		}
	}
}
