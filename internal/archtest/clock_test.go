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
// clock.NewFake, for any import name of internal/clock.
func fakeClockUses(fset *token.FileSet, f *ast.File) []token.Position {
	names := map[string]bool{}
	for _, imp := range f.Imports {
		if strings.HasSuffix(strings.Trim(imp.Path.Value, `"`), "/internal/clock") {
			n := "clock"
			if imp.Name != nil {
				n = imp.Name.Name
			}
			names[n] = true
		}
	}
	var out []token.Position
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
		if filepath.Base(filepath.Dir(p)) == "clock" {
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

// TestFakeClockOnlyInTestsIsLive: the scan finds a use when one is there, under any import name.
func TestFakeClockOnlyInTestsIsLive(t *testing.T) {
	src := `package x
import c "github.com/StudlySpud/mintmark/internal/clock"
var k = c.NewFake
var _ *c.Fake`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(fakeClockUses(fset, f)); n != 2 {
		t.Fatalf("found %d uses, want 2", n)
	}
}
