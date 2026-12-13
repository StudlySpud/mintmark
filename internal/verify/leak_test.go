package verify

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// T051, N2: every scenario's output is checked for secret values. testkit.Verify does it for the
// binary (text and JSON, online and offline) and fixture.run for in-process runs. This test checks
// that no test goes round them: the binary is run only through testkit.Verify, and Run only
// through fixture.run.
func TestLeak_EveryScenarioIsChecked(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil || len(files) < 5 {
		t.Fatalf("test files: %v %v", files, err)
	}
	fset := token.NewFileSet()
	for _, file := range files {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			inRunHelper := fn.Recv != nil && fn.Name.Name == "run"
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					if fun.Name == "Run" && !inRunHelper {
						t.Errorf("%s: Run called directly; use fixture.run, which checks for leaks", fset.Position(call.Pos()))
					}
				case *ast.SelectorExpr:
					if x, ok := fun.X.(*ast.Ident); ok && x.Name == "testkit" && (fun.Sel.Name == "Binary" || fun.Sel.Name == "Run") {
						t.Errorf("%s: testkit.%s called directly; use testkit.Verify, which checks for leaks", fset.Position(call.Pos()), fun.Sel.Name)
					}
					if x, ok := fun.X.(*ast.Ident); ok && x.Name == "exec" && fun.Sel.Name == "Command" && strings.Contains(exprString(call), "mintmark") {
						t.Errorf("%s: the binary run directly", fset.Position(call.Pos()))
					}
				}
				return true
			})
		}
	}
}

func exprString(call *ast.CallExpr) string {
	var b strings.Builder
	for _, a := range call.Args {
		if l, ok := a.(*ast.BasicLit); ok {
			b.WriteString(l.Value)
		}
	}
	return b.String()
}

// TestLeak_CheckIsLive: the leak check fails on a canary value, so a passing suite means something.
func TestLeak_CheckIsLive(t *testing.T) {
	ft := &fakeT{T: t}
	testkit.CheckNoLeak(ft, []byte("output with "+testkit.Canary("x")+" in it"))
	if !ft.failed {
		t.Error("CheckNoLeak did not fail on a canary value")
	}
}

type fakeT struct {
	*testing.T
	failed bool
}

func (f *fakeT) Errorf(string, ...any) { f.failed = true }
func (f *fakeT) Helper()               {}
