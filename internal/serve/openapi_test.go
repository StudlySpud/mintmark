package serve

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/mint"
	"github.com/StudlySpud/mintmark/internal/receipt"
)

// apiDoc is the part of the OpenAPI document the test reads.
type apiDoc struct {
	OpenAPI    string                                `json:"openapi"`
	Servers    []map[string]any                      `json:"servers"`
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		Schemas map[string]schema `json:"schemas"`
	} `json:"components"`
}

type schema struct {
	Type       any               `json:"type"`
	Enum       []any             `json:"enum"`
	Pattern    string            `json:"pattern"`
	Minimum    *int              `json:"minimum"`
	Maximum    *int              `json:"maximum"`
	MinItems   *int              `json:"minItems"`
	MaxItems   *int              `json:"maxItems"`
	MinLength  *int              `json:"minLength"`
	MaxLength  *int              `json:"maxLength"`
	Required   []string          `json:"required"`
	Properties map[string]schema `json:"properties"`
	Items      *schema           `json:"items"`
}

func loadDoc(t *testing.T) apiDoc {
	t.Helper()
	var d apiDoc
	if err := json.Unmarshal(openAPI, &d); err != nil {
		t.Fatalf("openapi.json: %v", err)
	}
	return d
}

// errorCodesUsed are the codes the package answers with: the third argument of every writeError
// call and the second of every refuse call in its non-test files.
func errorCodesUsed(t *testing.T) []string {
	t.Helper()
	files, _ := filepath.Glob("*.go")
	seen := map[string]bool{}
	fset := token.NewFileSet()
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			at := map[string]int{"writeError": 2, "refuse": 1}[id.Name]
			if at == 0 || len(call.Args) <= at {
				return true
			}
			lit, ok := call.Args[at].(*ast.BasicLit)
			if arg, isIdent := call.Args[at].(*ast.Ident); isIdent && arg.Name == "code" {
				return true // mint's refuse passes its own literal code on
			}
			if !ok {
				t.Errorf("%s: %s with a code that is not a literal", fset.Position(call.Pos()), id.Name)
				return true
			}
			s, _ := strconv.Unquote(lit.Value)
			seen[s] = true
			return true
		})
	}
	return apiKeys(seen)
}

// specErrorCodes are the codes of the error table in docs/reference/mint-api.md.
func specErrorCodes(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("../../docs/reference/mint-api.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "\n## Errors\n")
	if i < 0 {
		t.Fatal("no Errors section in docs/reference/mint-api.md")
	}
	s = s[i+11:]
	if j := strings.Index(s, "\n## "); j >= 0 {
		s = s[:j]
	}
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^\\| [0-9]{3} \\| `([a-z_]+)` \\|").FindAllStringSubmatch(s, -1) {
		seen[m[1]] = true
	}
	return apiKeys(seen)
}

func apiKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func strs(v []any) []string {
	var out []string
	for _, x := range v {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// TestOpenAPI_FR021_MatchesServer: the OpenAPI description is exactly the routed API (F37,
// research R9): its paths and methods are the router's; its error codes are those of section 5.4
// and those the server answers with; the request schema's patterns, bounds and type enum are
// internal/mint's; the readiness warnings are /readyz's; and no absolute server URL is given.
func TestOpenAPI_FR021_MatchesServer(t *testing.T) {
	d := loadDoc(t)
	if d.OpenAPI != "3.1.0" || len(d.Servers) != 0 {
		t.Errorf("openapi %q, servers %v: want 3.1.0 and no servers entry", d.OpenAPI, d.Servers)
	}
	doc := map[string]string{}
	for path, ops := range d.Paths {
		if len(ops) != 1 {
			t.Errorf("%s has %d operations, want 1", path, len(ops))
		}
		for m := range ops {
			doc[path] = strings.ToUpper(m)
		}
	}
	if !reflect.DeepEqual(doc, routes) {
		t.Errorf("paths and methods:\n document %v\n router   %v", doc, routes)
	}

	sc := d.Components.Schemas
	codes := strs(sc["Error"].Properties["error"].Enum)
	sort.Strings(codes)
	if spec := specErrorCodes(t); len(spec) < 8 || !slices.Equal(codes, spec) {
		t.Errorf("error codes: document %v, section 5.4 %v", codes, spec)
	}
	if used := errorCodesUsed(t); !slices.Equal(used, codes) {
		t.Errorf("error codes: the server answers %v, the document lists %v", used, codes)
	}

	req, sec := sc["MintRequest"], sc["Secret"]
	if req.Properties["host"].Pattern != mint.HostPattern || req.Properties["service"].Pattern != mint.ServicePattern ||
		sec.Properties["name"].Pattern != mint.NamePattern {
		t.Error("a request pattern differs from internal/mint's")
	}
	if s := req.Properties["secrets"]; s.MinItems == nil || *s.MinItems != 1 || s.MaxItems == nil || *s.MaxItems != mint.MaxSecrets {
		t.Error("secrets' bounds differ")
	}
	if !slices.Equal(req.Required, []string{"host", "service", "secrets"}) || !slices.Equal(sec.Required, []string{"name", "type", "rotation"}) {
		t.Errorf("required fields: %v %v", req.Required, sec.Required)
	}
	var types []string
	params := map[string]bool{}
	for _, ti := range mint.Types {
		types = append(types, ti.Type)
		if ti.Parameter != "" {
			params[ti.Parameter] = true
			p := sec.Properties[ti.Parameter]
			if p.Minimum == nil || *p.Minimum != ti.Min || p.Maximum == nil || *p.Maximum != ti.Max {
				t.Errorf("%s's bounds differ from internal/mint's", ti.Parameter)
			}
		}
	}
	if !slices.Equal(strs(sec.Properties["type"].Enum), types) {
		t.Errorf("type enum %v, internal/mint %v", sec.Properties["type"].Enum, types)
	}
	want := map[string]bool{"name": true, "type": true, "rotation": true, "comment": true}
	for p := range params {
		want[p] = true
	}
	for p := range sec.Properties {
		if !want[p] {
			t.Errorf("the document allows a secret field %q the server refuses", p)
		}
		delete(want, p)
	}
	if len(want) != 0 {
		t.Errorf("the document leaves out secret fields %v", want)
	}
	if !slices.Equal(strs(sec.Properties["rotation"].Enum), []string{receipt.RotationAllowed, receipt.RotationForbidden}) {
		t.Error("rotation enum differs")
	}
	c := sec.Properties["comment"]
	if c.MinLength == nil || *c.MinLength != 1 || c.MaxLength == nil || *c.MaxLength != 200 ||
		receipt.CheckComment(strings.Repeat("a", 200)) != nil || receipt.CheckComment(strings.Repeat("a", 201)) == nil {
		t.Error("comment bounds differ")
	}
	warn := strs(sc["Readiness"].Properties["warnings"].Items.Enum)
	if !slices.Equal(warn, []string{warnAuditFileLarge, warnAuditWriteFailed, warnTLSExpiring}) {
		t.Errorf("readiness warnings %v", warn)
	}
}

// TestOpenAPI_Served: the document is served as it is embedded, with no token, ready or not.
func TestOpenAPI_Served(t *testing.T) {
	ip := newInProcess(t)
	ip.s.swapTrust(nil)
	w := get(ip.s, "/v1/openapi.json")
	if w.Code != 200 || w.Body.String() != string(openAPI) || w.Header().Get("Content-Type") != "application/json; charset=utf-8" ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
}
