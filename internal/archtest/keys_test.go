package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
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
	"ParsePKCS1PrivateKey", "ParsePKCS8PrivateKey", "ParseECPrivateKey",
	"SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE", "SOPS_AGE_KEY_CMD", "SOPS_AGE_SSH_PRIVATE_KEY_FILE",
}

// tlsKeyLoaders load a TLS private key: the one named exception to invariant 2 (product spec
// N22), allowed only in internal/tlskey, through Go's standard TLS library (FR-001, research R1).
var tlsKeyLoaders = map[string]string{"LoadX509KeyPair": "internal/tlskey/", "X509KeyPair": "internal/tlskey/"}

// keyNameViolation says why the name found in the file at r is not allowed there, or "".
func keyNameViolation(r, name string) string {
	for _, bad := range forbidden {
		if name == bad || strings.HasPrefix(name, bad+"=") {
			return "names " + bad + ": product code never handles a private key"
		}
	}
	if dir, ok := tlsKeyLoaders[name]; ok && !strings.HasPrefix(r, dir) {
		return "names " + name + ": only " + dir + " loads the TLS key"
	}
	return ""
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
			if why := keyNameViolation(rel(p), name); why != "" {
				t.Errorf("%s: %s", fset.Position(n.Pos()), why)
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

// TestTLSKeyRuleIsLive: the TLS-key loaders pass in internal/tlskey and are refused elsewhere,
// and the private-key parsers are refused everywhere, internal/tlskey included.
func TestTLSKeyRuleIsLive(t *testing.T) {
	for _, c := range []struct {
		file, name string
		bad        bool
	}{
		{"internal/tlskey/tlskey.go", "LoadX509KeyPair", false},
		{"internal/tlskey/tlskey.go", "X509KeyPair", false},
		{"internal/serve/tls.go", "LoadX509KeyPair", true},
		{"internal/serve/healthcheck.go", "X509KeyPair", true},
		{"cmd/mintmark/main.go", "LoadX509KeyPair", true},
		{"internal/tlskey/tlskey.go", "ParsePKCS8PrivateKey", true},
		{"internal/tlskey/tlskey.go", "ParsePKCS1PrivateKey", true},
		{"internal/tlskey/tlskey.go", "ParseECPrivateKey", true},
		{"internal/tlskey/tlskey.go", "ParseRawPrivateKey", true},
		{"internal/serve/tls.go", "ParsePKCS8PrivateKey", true},
		{"internal/serve/tls.go", "LoadX509KeyPairs", false},
	} {
		if got := keyNameViolation(c.file, c.name) != ""; got != c.bad {
			t.Errorf("%s naming %s: refused %v, want %v", c.file, c.name, got, c.bad)
		}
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

// confinedImports: packages that only some product directories may import (product spec N8,
// F1). The minter's HTTP server and its sockets live in internal/serve alone, Mintmark's outbound
// calls (the mint client, trust add, the status commands) in internal/client alone (milestone 6
// research R1, with the direction between the two tested below), and no product
// code brings in another server stack (x/net, gRPC), so no other package grows an endpoint; and
// no product code imports math/rand, so every minted value and token comes from crypto/rand.
// A path confines itself and everything under it (net/http covers net/http/httptest). The one
// part of x/net allowed is netutil, for the minter's connection cap, in internal/serve only
// (research R3); the longest entry wins, so the rest of x/net stays refused there.
var confinedImports = map[string][]string{
	"net":                      {"internal/serve/"},
	"net/http":                 {"internal/serve/", "internal/client/"},
	"golang.org/x/net":         nil,
	"golang.org/x/net/netutil": {"internal/serve/"},
	"google.golang.org/grpc":   nil,
	"math/rand":                nil,
}

// confinedRule is the rule of confinedImports that covers path, if any: the longest entry that
// is path or a parent of it, so net/http's rule, not net's, covers net/http/fcgi. net/netip and
// net/url are other packages, not under net's rule.
func confinedRule(path string) (string, bool) {
	best := ""
	for p := range confinedImports {
		if (path == p || strings.HasPrefix(path, p+"/")) && len(p) > len(best) {
			best = p
		}
	}
	if best == "net" && path != "net" {
		return "", false
	}
	return best, best != ""
}

// importViolations returns, for the import paths of a file at r, the confined ones r may not
// import.
func importViolations(r string, paths []string) []string {
	var bad []string
	for _, path := range paths {
		rule, confined := confinedRule(path)
		if !confined {
			continue
		}
		dirs := confinedImports[rule]
		ok := false
		for _, d := range dirs {
			ok = ok || strings.HasPrefix(r, d)
		}
		if !ok {
			bad = append(bad, path)
		}
	}
	return bad
}

// TestConfinedImports: net/http only in internal/serve, math/rand nowhere; and the minted
// values (internal/mint) and tokens (internal/tokens) do draw on crypto/rand.
func TestConfinedImports(t *testing.T) {
	fset := token.NewFileSet()
	cryptoRand := map[string]bool{}
	for _, p := range productFiles(t) {
		f, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		r := rel(p)
		var paths []string
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			paths = append(paths, path)
			if path == "crypto/rand" {
				cryptoRand[filepath.ToSlash(filepath.Dir(r))] = true
			}
		}
		for _, bad := range importViolations(r, paths) {
			rule, _ := confinedRule(bad)
			if dirs := confinedImports[rule]; len(dirs) > 0 {
				t.Errorf("%s imports %s, which only %s may", r, bad, strings.Join(dirs, ", "))
			} else {
				t.Errorf("%s imports %s, which no product code may", r, bad)
			}
		}
	}
	for _, d := range []string{"internal/mint", "internal/tokens"} {
		if !cryptoRand[d] {
			t.Errorf("%s does not import crypto/rand: where does its randomness come from?", d)
		}
	}
}

// forbiddenInternal: Mintmark packages that a directory may not import (milestone 6 research
// R1). The minter makes no outbound call (N7), so internal/serve never imports the client; and a
// deploy needs no network (F15), so the host's render, ledger and index code import neither the
// client nor the server.
var forbiddenInternal = map[string][]string{
	"internal/serve/":  {"internal/client"},
	"internal/render/": {"internal/client", "internal/serve"},
	"internal/ledger/": {"internal/client", "internal/serve"},
	"internal/index/":  {"internal/client", "internal/serve"},
}

const module = "github.com/StudlySpud/mintmark/"

// internalViolations returns the imports of a file at r that forbiddenInternal refuses.
func internalViolations(r string, paths []string) []string {
	var bad []string
	for dir, refused := range forbiddenInternal {
		if !strings.HasPrefix(r, dir) {
			continue
		}
		for _, path := range paths {
			for _, f := range refused {
				if path == module+f || strings.HasPrefix(path, module+f+"/") {
					bad = append(bad, path)
				}
			}
		}
	}
	return bad
}

// TestForbiddenInternalImports: the minter never imports the outbound client, and the host's
// deploy code imports no network package of Mintmark's.
func TestForbiddenInternalImports(t *testing.T) {
	fset := token.NewFileSet()
	for _, p := range productFiles(t) {
		f, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		var paths []string
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			paths = append(paths, path)
		}
		for _, bad := range internalViolations(rel(p), paths) {
			t.Errorf("%s imports %s, which it may not (research R1)", rel(p), bad)
		}
	}
}

// TestForbiddenInternalDeps: the same rule over every package a confined one depends on, however
// indirectly (phase 1 review M1): a shared helper that imported the client would otherwise give
// the minter outbound code unnoticed. TestForbiddenInternalImports keeps the per-file messages.
func TestForbiddenInternalDeps(t *testing.T) {
	for dir, refused := range forbiddenInternal {
		pkg := "./" + strings.TrimSuffix(dir, "/") + "/..."
		if _, err := os.Stat(filepath.Join(root, dir)); err != nil {
			continue // a package a later phase creates
		}
		deps := goListDeps(t, pkg)
		for _, d := range deps {
			for _, f := range refused {
				if d == module+f || strings.HasPrefix(d, module+f+"/") {
					t.Errorf("%s depends on %s, which it may not, even indirectly (research R1)", pkg, d)
				}
			}
		}
	}
}

// goListDeps is every package pkg depends on, from go list -deps, test files excluded.
func goListDeps(t *testing.T, pkg string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", pkg)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
	}
	return strings.Fields(string(out))
}

// TestForbiddenInternalImportsIsLive: the rule refuses what it should.
func TestForbiddenInternalImportsIsLive(t *testing.T) {
	for _, c := range []struct {
		file, path string
		bad        bool
	}{
		{"internal/serve/http.go", module + "internal/client", true},
		{"internal/serve/http.go", module + "internal/status", false},
		{"internal/render/render.go", module + "internal/client", true},
		{"internal/render/render.go", module + "internal/serve", true},
		{"internal/ledger/rules.go", module + "internal/serve", true},
		{"internal/index/index.go", module + "internal/client", true},
		{"internal/render/render.go", module + "internal/verify", false},
		{"cmd/mintmark/mint.go", module + "internal/client", false},
		{"internal/serve/http.go", module + "internal/clientx", false},
	} {
		if got := len(internalViolations(c.file, []string{c.path})) > 0; got != c.bad {
			t.Errorf("%s importing %s: refused %v, want %v", c.file, c.path, got, c.bad)
		}
	}
}

// TestConfinedImportsIsLive: the rule refuses what it should, so a passing TestConfinedImports
// means something.
func TestConfinedImportsIsLive(t *testing.T) {
	for _, c := range []struct {
		file, path string
		bad        bool
	}{
		{"internal/serve/http.go", "net/http", false},
		{"internal/verify/verify.go", "net/http", true},
		{"cmd/mintmark/main.go", "net/http", true},
		{"internal/mint/generate.go", "math/rand", true},
		{"internal/tokens/token.go", "math/rand/v2", true},
		{"internal/mint/generate.go", "crypto/rand", false},
		{"internal/verify/verify.go", "net/http/httptest", true},
		{"internal/verify/verify.go", "net/http/fcgi", true},
		{"internal/verify/verify.go", "net/http/cgi", true},
		{"internal/serve/http.go", "net/http/httptest", false},
		{"internal/verify/verify.go", "net", true},
		{"internal/serve/http.go", "net", false},
		{"internal/config/config.go", "net/netip", false},
		{"internal/config/config.go", "net/url", false},
		{"internal/verify/verify.go", "golang.org/x/net/http2", true},
		{"internal/serve/http.go", "golang.org/x/net/http2", true},
		{"internal/verify/verify.go", "google.golang.org/grpc", true},
		{"internal/verify/verify.go", "google.golang.org/grpc/credentials", true},
		{"internal/verify/verify.go", "math/rand/v2", true},
		{"internal/verify/verify.go", "golang.org/x/netx", false},
		{"internal/serve/http.go", "golang.org/x/net/netutil", false},
		{"internal/verify/verify.go", "golang.org/x/net/netutil", true},
		{"cmd/mintmark/main.go", "golang.org/x/net/netutil", true},
		{"internal/serve/http.go", "golang.org/x/net/http2/h2c", true},
		{"internal/serve/http.go", "golang.org/x/net/websocket", true},
		{"internal/client/transport.go", "net/http", false},
		{"internal/client/transport.go", "net", true},
		{"internal/client/transport.go", "net/http/httptest", false},
		{"internal/client/transport.go", "golang.org/x/net/netutil", true},
		{"internal/render/render.go", "net/http", true},
		{"internal/ledger/file.go", "net/http", true},
	} {
		if got := len(importViolations(c.file, []string{c.path})) > 0; got != c.bad {
			t.Errorf("%s importing %s: refused %v, want %v", c.file, c.path, got, c.bad)
		}
	}
}
