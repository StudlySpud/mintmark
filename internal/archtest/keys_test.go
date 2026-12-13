package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// forbidden names: APIs that generate or parse a private key, and the environment variables that
// carry one. Product code never handles a private key (invariants 1 and 2, research R12): it
// signs through ssh-keygen and, from milestone 6, decrypts through sops.
var forbidden = []string{
	"GenerateHybridIdentity", "GenerateX25519Identity", "ParseIdentities", "ParseHybridIdentity",
	"ParseX25519Identity", "ParsePrivateKey", "ParseRawPrivateKey", "ParsePrivateKeyWithPassphrase",
	"ParseRawPrivateKeyWithPassphrase", "NewSignerFromKey", "NewSignerFromSigner",
	"SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE", "SOPS_AGE_KEY_CMD", "SOPS_AGE_SSH_PRIVATE_KEY_FILE",
}

// productFiles lists every non-test Go file under cmd/ and internal/, except the test kit.
func productFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testkit" {
				return filepath.SkipDir
			}
			if !d.IsDir() && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(files) < 10 {
		t.Fatalf("only %d product files found: the test is not reading the code", len(files))
	}
	return files
}

// TestNoPrivateKeyHandling: no product file calls a key-parsing API or names a key-carrying
// environment variable, as an identifier or as a string ("NAME" or "NAME=..."). Comments are not
// checked.
func TestNoPrivateKeyHandling(t *testing.T) {
	fset := token.NewFileSet()
	for _, p := range productFiles(t) {
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			var name string
			switch n := n.(type) {
			case *ast.Ident:
				name = n.Name
			case *ast.BasicLit:
				if n.Kind == token.STRING {
					name, _ = strconv.Unquote(n.Value)
				}
			default:
				return true
			}
			for _, bad := range forbidden {
				if name == bad || strings.HasPrefix(name, bad+"=") {
					t.Errorf("%s: names %s: product code never handles a private key", fset.Position(n.Pos()), bad)
				}
			}
			return true
		})
	}
}

// TestTestkitOnlyInTests: the test kit generates throwaway private keys, so only tests import it.
func TestTestkitOnlyInTests(t *testing.T) {
	fset := token.NewFileSet()
	for _, p := range productFiles(t) {
		f, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if path, _ := strconv.Unquote(imp.Path.Value); strings.HasSuffix(path, "/internal/testkit") {
				t.Errorf("%s imports the test kit", p)
			}
		}
	}
}

// TestForbiddenListIsLive: the scan finds a forbidden name when one is there, so a passing
// TestNoPrivateKeyHandling means something.
func TestForbiddenListIsLive(t *testing.T) {
	src := "package x\nimport \"os\"\nfunc f() { _ = os.Getenv(\"SOPS_AGE_KEY_FILE\"); ssh.ParsePrivateKey(nil) }\n"
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			found[n.Name] = true
		case *ast.BasicLit:
			s, _ := strconv.Unquote(n.Value)
			found[s] = true
		}
		return true
	})
	if !found["SOPS_AGE_KEY_FILE"] || !found["ParsePrivateKey"] {
		t.Errorf("the scan missed a forbidden name: %v", found)
	}
}

// rel is p relative to the repository root, with forward slashes.
func rel(p string) string {
	r, _ := filepath.Rel(root, p)
	return filepath.ToSlash(r)
}

// TestToolsRunOnlyFromTheirPackages: only internal/sign starts ssh-keygen and reads
// MINTMARK_OPERATOR_KEY, and only internal/sopsrun starts sops (research R13): one place each
// where a tool that finds a private key is run, so the rest of the code cannot reach one.
func TestToolsRunOnlyFromTheirPackages(t *testing.T) {
	allowed := map[string]string{"ssh-keygen": "internal/sign/", "sops": "internal/sopsrun/", "MINTMARK_OPERATOR_KEY": "internal/sign/"}
	fset := token.NewFileSet()
	for _, p := range productFiles(t) {
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		r := rel(p)
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "Command" && sel.Sel.Name != "CommandContext") {
					return true
				}
				for _, a := range n.Args {
					lit, ok := a.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					name, _ := strconv.Unquote(lit.Value)
					if pkg, ok := allowed[name]; ok && !strings.HasPrefix(r, pkg) {
						t.Errorf("%s: starts %s, which only %s may", fset.Position(n.Pos()), name, pkg)
					}
				}
			case *ast.BasicLit:
				if s, _ := strconv.Unquote(n.Value); s == "MINTMARK_OPERATOR_KEY" && !strings.HasPrefix(r, allowed[s]) {
					t.Errorf("%s: names MINTMARK_OPERATOR_KEY, which only internal/sign may read", fset.Position(n.Pos()))
				}
			}
			return true
		})
	}
}

// TestPolicyStandsAlone: internal/policy, which the minter will load too, depends on neither the
// operator commands nor verify.
func TestPolicyStandsAlone(t *testing.T) {
	fset := token.NewFileSet()
	for _, p := range productFiles(t) {
		if !strings.HasPrefix(rel(p), "internal/policy/") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if strings.HasSuffix(path, "/internal/operator") || strings.HasSuffix(path, "/internal/verify") {
				t.Errorf("%s imports %s", rel(p), path)
			}
		}
	}
}

// TestNoFeatureSpecNumbersInOutput: messages cite the product spec (F14, N2), never a feature
// spec's own numbers (FR-013, research R10, SC-004), which mean nothing to an operator and are
// not kept once a milestone ships.
func TestNoFeatureSpecNumbersInOutput(t *testing.T) {
	bad := regexp.MustCompile(`\bFR-[0-9]|\bresearch R[0-9]|\bSC-[0-9]`)
	fset := token.NewFileSet()
	for _, p := range productFiles(t) {
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING && bad.MatchString(lit.Value) {
				t.Errorf("%s: a message cites a feature spec: %s", fset.Position(lit.Pos()), lit.Value)
			}
			return true
		})
	}
}
