package mint

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/policy"
)

// pol is the policy defaults that matter here: prefix required, _unencrypted refused.
func pol() *policy.Policy {
	return &policy.Policy{RequireServicePrefix: true, UnencryptedSuffixes: []string{"_unencrypted"}}
}

// example is section 5.2's request.
const example = `{
  "host": "app-host-02",
  "service": "myapp",
  "secrets": [
    { "name": "MYAPP_JWT_SECRET", "type": "base64", "bytes": 32, "rotation": "allowed",
      "comment": "Signs login sessions. Changing it logs everyone out." },
    { "name": "MYAPP_DB_PASSWORD", "type": "alphanumeric", "length": 32, "rotation": "allowed" },
    { "name": "MYAPP_DATA_KEY", "type": "base64", "bytes": 32, "rotation": "forbidden",
      "comment": "Encrypts stored files. Changing it makes them unreadable." }
  ],
  "dry_run": false
}`

// TestParseRequest_Example: section 5.2's example parses into its fields, secrets in order.
func TestParseRequest_Example(t *testing.T) {
	r, err := ParseRequest([]byte(example), pol())
	if err != nil {
		t.Fatal(err)
	}
	if r.Host != "app-host-02" || r.Service != "myapp" || r.DryRun || len(r.Secrets) != 3 {
		t.Fatalf("%+v", r)
	}
	want := []Secret{
		{"MYAPP_JWT_SECRET", TypeBase64, 32, "allowed", "Signs login sessions. Changing it logs everyone out."},
		{"MYAPP_DB_PASSWORD", TypeAlphanumeric, 32, "allowed", ""},
		{"MYAPP_DATA_KEY", TypeBase64, 32, "forbidden", "Encrypts stored files. Changing it makes them unreadable."},
	}
	for i, s := range r.Secrets {
		if s != want[i] {
			t.Errorf("secret %d: %+v", i, s)
		}
	}
	r, err = ParseRequest([]byte(`{"host":"h","service":"my-app","dry_run":true,"secrets":[{"name":"MY_APP_ID","type":"uuid","rotation":"allowed"}]}`), pol())
	if err != nil || !r.DryRun || r.Secrets[0].Size != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	// Without require_service_prefix any valid name passes; a \u escape pair is a real character.
	p := pol()
	p.RequireServicePrefix = false
	if _, err := ParseRequest([]byte(`{"host":"h","service":"s","secrets":[{"name":"OTHER","type":"hex","bytes":16,"rotation":"allowed","comment":"a 😀 b"}]}`), p); err != nil {
		t.Fatal(err)
	}
}

// secret builds a one-secret request with the given secret members (JSON text).
func secret(members string) string {
	return `{"host":"app-host-01","service":"myapp","secrets":[{` + members + `}]}`
}

const ok = `"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"`

// TestParseRequest_Refused: every structure (step 5) and field (step 6) rule, each naming the
// path and the rule.
func TestParseRequest_Refused(t *testing.T) {
	long := strings.Repeat("x", 201)
	cases := map[string]struct{ body, path, rule string }{
		// Step 5: structure.
		"over 16 KiB":            {`{"host":"` + strings.Repeat("a", MaxBody) + `"}`, "body", "larger than 16384"},
		"invalid UTF-8":          {"{\"host\":\"\xff\"}", "body", "UTF-8"},
		"lone high surrogate":    {secret(ok + `,"comment":"a\ud800"`), "body", "lone surrogate"},
		"lone low surrogate":     {secret(ok + `,"comment":"\udc00a"`), "body", "lone surrogate"},
		"reversed surrogates":    {secret(ok + `,"comment":"\udc00\ud800"`), "body", "lone surrogate"},
		"not JSON":               {`host=x`, "body", "not valid JSON"},
		"truncated":              {`{"host":"x"`, "body", "not valid JSON"},
		"a list":                 {`[]`, "body", "one JSON object"},
		"a string":               {`"x"`, "body", "one JSON object"},
		"empty":                  {``, "body", "not valid JSON"},
		"trailing object":        {`{"host":"x"} {}`, "body", "data after"},
		"trailing garbage":       {`{"host":"x"}x`, "body", "data after"},
		"unknown top field":      {`{"host":"x","colour":"blue"}`, "body", "unknown field"},
		"unknown secret field":   {secret(ok + `,"value":"hunter2"`), "secrets[0]", "unknown field"},
		"duplicate top key":      {`{"host":"a","host":"b"}`, "host", "duplicate key"},
		"duplicate secret key":   {secret(ok + `,"name":"MYAPP_Y"`), "secrets[0].name", "duplicate key"},
		"host a number":          {`{"host":1}`, "host", "must be a string"},
		"host null":              {`{"host":null}`, "host", "must be a string"},
		"host an object":         {`{"host":{"a":1}}`, "host", "must be a string"},
		"dry_run a string":       {`{"dry_run":"true"}`, "dry_run", "true or false"},
		"secrets an object":      {`{"secrets":{}}`, "secrets", "must be a list"},
		"secret a string":        {`{"secrets":["MYAPP_X"]}`, "secrets[0]", "must be an object"},
		"bytes a string":         {secret(`"bytes":"16"`), "secrets[0].bytes", "must be an integer"},
		"bytes a float":          {secret(`"bytes":16.0`), "secrets[0].bytes", "must be an integer"},
		"bytes an exponent":      {secret(`"bytes":1e2`), "secrets[0].bytes", "must be an integer"},
		"over 32 secrets":        {`{"secrets":[` + strings.Repeat(`{},`, 32) + `{}]}`, "secrets", "1 to 32"},
		"bad JSON in wrong type": {`{"host":{"a":}}`, "body", "not valid JSON"},
		// Step 6: field rules, in field order.
		"host missing":          {`{"service":"myapp","secrets":[]}`, "host", "is required"},
		"host uppercase":        {`{"host":"App","service":"myapp"}`, "host", "must match"},
		"host traversal":        {`{"host":"../x","service":"myapp"}`, "host", "must match"},
		"service missing":       {`{"host":"h"}`, "service", "is required"},
		"service underscore":    {`{"host":"h","service":"my_app"}`, "service", "must match"},
		"service slash":         {`{"host":"h","service":"a/b"}`, "service", "must match"},
		"secrets missing":       {`{"host":"h","service":"s"}`, "secrets", "is required"},
		"secrets empty":         {`{"host":"h","service":"s","secrets":[]}`, "secrets", "1 to 32"},
		"name missing":          {secret(`"type":"hex"`), "secrets[0].name", "is required"},
		"name lowercase":        {secret(`"name":"myapp_x"`), "secrets[0].name", "must match"},
		"name too long":         {secret(`"name":"MYAPP_` + strings.Repeat("X", 59) + `"`), "secrets[0].name", "must match"},
		"name SOPS_":            {`{"host":"h","service":"sops","secrets":[{"name":"SOPS_X"}]}`, "secrets[0].name", "SOPS_"},
		"name _unencrypted":     {secret(`"name":"MYAPP_X_unencrypted"`), "secrets[0].name", "must match"},
		"name prefix":           {secret(`"name":"OTHER_X"`), "secrets[0].name", "must start with MYAPP_"},
		"name duplicate":        {`{"host":"h","service":"myapp","secrets":[{` + ok + `},{` + ok + `}]}`, "secrets[1].name", "duplicate name"},
		"type missing":          {secret(`"name":"MYAPP_X"`), "secrets[0].type", "is required"},
		"type unknown":          {secret(`"name":"MYAPP_X","type":"base32"`), "secrets[0].type", "must be one of"},
		"bytes missing":         {secret(`"name":"MYAPP_X","type":"hex"`), "secrets[0].bytes", "is required for type hex"},
		"length for hex":        {secret(`"name":"MYAPP_X","type":"hex","bytes":16,"length":16`), "secrets[0].length", "not allowed"},
		"bytes for alnum":       {secret(`"name":"MYAPP_X","type":"alphanumeric","bytes":16`), "secrets[0].bytes", "not allowed"},
		"bytes for uuid":        {secret(`"name":"MYAPP_X","type":"uuid","bytes":16`), "secrets[0].bytes", "not allowed"},
		"bytes 15":              {secret(`"name":"MYAPP_X","type":"hex","bytes":15`), "secrets[0].bytes", "16 to 128"},
		"bytes 129":             {secret(`"name":"MYAPP_X","type":"hex","bytes":129`), "secrets[0].bytes", "16 to 128"},
		"bytes negative":        {secret(`"name":"MYAPP_X","type":"hex","bytes":-16`), "secrets[0].bytes", "16 to 128"},
		"bytes huge":            {secret(`"name":"MYAPP_X","type":"hex","bytes":99999999999999999999999`), "secrets[0].bytes", "16 to 128"},
		"rotation missing":      {secret(`"name":"MYAPP_X","type":"uuid"`), "secrets[0].rotation", "is required"},
		"rotation other":        {secret(`"name":"MYAPP_X","type":"uuid","rotation":"never"`), "secrets[0].rotation", "allowed or forbidden"},
		"comment empty":         {secret(ok + `,"comment":""`), "secrets[0].comment", "1 to 200"},
		"comment too long":      {secret(ok + `,"comment":"` + long + `"`), "secrets[0].comment", "1 to 200"},
		"comment leading space": {secret(ok + `,"comment":" x"`), "secrets[0].comment", "1 to 200"},
		"comment newline":       {secret(ok + `,"comment":"a\nb"`), "secrets[0].comment", "1 to 200"},
		"comment bidi override": {secret(ok + `,"comment":"a‮b"`), "secrets[0].comment", "1 to 200"},
		"comment null":          {secret(ok + `,"comment":null`), "secrets[0].comment", "must be a string"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseRequest([]byte(c.body), pol())
			var fe *FieldError
			if !errors.As(err, &fe) {
				t.Fatalf("got %v, want a FieldError", err)
			}
			if fe.Path != c.path || !strings.Contains(fe.Rule, c.rule) {
				t.Errorf("got %q, want path %q and a rule with %q", err, c.path, c.rule)
			}
			for _, v := range []string{"hunter2", "App", "base32", "never", "OTHER_X", "myapp_x"} {
				if strings.Contains(err.Error(), v) {
					t.Errorf("error repeats the submitted %q: %v", v, err)
				}
			}
		})
	}
	// A configured suffix other than the default.
	p := pol()
	p.UnencryptedSuffixes = []string{"_PLAIN"}
	_, err := ParseRequest([]byte(secret(`"name":"MYAPP_X_PLAIN"`)), p)
	if err == nil || err.Error() != "secrets[0].name: must not end with _PLAIN" {
		t.Errorf("configured suffix: %v", err)
	}
}

// TestServicePrefix_F64: the service in upper case with '-' as '_', then '_'.
func TestServicePrefix_F64(t *testing.T) {
	for in, want := range map[string]string{"myapp": "MYAPP_", "my-app": "MY_APP_", "a1-b2-c3": "A1_B2_C3_"} {
		if got := ServicePrefix(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

// errorShape is every error ParseRequest may give: a path built only from the contract's field
// names and indexes, and a rule from a fixed set. Only "must start with" carries request text,
// the prefix made from a service that already passed its rule.
var errorShape = regexp.MustCompile(`^(body|host|service|dry_run|secrets(\[[0-9]+\](\.(name|type|bytes|length|rotation|comment))?)?): ` +
	`(is larger than 16384 bytes|is not valid UTF-8|has a \\u escape of a lone surrogate|is not valid JSON|must be one JSON object|` +
	`has data after the JSON object|unknown field|duplicate key|must be a string|must be true or false|must be an integer|` +
	`must be a list|must be an object|must have 1 to 32 entries|is required|must match \^\[[^ ]*\$|duplicate name|` +
	`must not start with SOPS_|must not end with _unencrypted|must start with [A-Z0-9_]+_|` +
	`must be one of base64, base64url, hex, alphanumeric, uuid|is not allowed for type [a-z0-9]+|is required for type [a-z0-9]+|` +
	`must be 16 to 128|must be allowed or forbidden|must be 1 to 200 printable characters, with no leading or trailing space)$`)

// FuzzRequestParse: no input panics; every error has the fixed shape, so no submitted string can
// appear in it; anything accepted satisfies every rule.
func FuzzRequestParse(f *testing.F) {
	f.Add([]byte(example))
	f.Add([]byte(secret(ok)))
	f.Add([]byte(`{"host":"h","service":"s","secrets":[{"name":"S_X","type":"uuid","rotation":"forbidden","comment":"😀"}]}`))
	f.Add([]byte(`{"a":{"b":[1,{"c":null}]}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		r, err := ParseRequest(body, pol())
		if err != nil {
			if !errorShape.MatchString(err.Error()) {
				t.Fatalf("error outside the fixed shape: %q", err)
			}
			return
		}
		if !hostRule.MatchString(r.Host) || !serviceRule.MatchString(r.Service) || len(r.Secrets) < 1 || len(r.Secrets) > MaxSecrets {
			t.Fatalf("accepted %+v", r)
		}
		for _, s := range r.Secrets {
			if !nameRule.MatchString(s.Name) || !strings.HasPrefix(s.Name, ServicePrefix(r.Service)) || !isType(s.Type) {
				t.Fatalf("accepted %+v", s)
			}
			if _, err := Generate(s); err != nil {
				t.Fatalf("accepted a secret it cannot generate: %+v: %v", s, err)
			}
		}
		if !json.Valid(body) {
			t.Fatal("accepted invalid JSON")
		}
	})
}

func isType(t string) bool {
	_, ok := typeInfo(t)
	return ok
}

// TestTypes_F3Table: the exported table is F3's, in F3's order, and validation follows it: each
// type takes exactly its parameter, within its bounds.
func TestTypes_F3Table(t *testing.T) {
	want := []string{"base64:bytes:16:128", "base64url:bytes:16:128", "hex:bytes:16:128", "alphanumeric:length:16:128", "uuid::0:0"}
	if len(Types) != len(want) {
		t.Fatalf("%d types", len(Types))
	}
	for i, ti := range Types {
		if got := fmt.Sprintf("%s:%s:%d:%d", ti.Type, ti.Parameter, ti.Min, ti.Max); got != want[i] || ti.Output == "" {
			t.Errorf("type %d: %s, want %s", i, got, want[i])
		}
		for _, p := range []string{"bytes", "length"} {
			for _, n := range []int{ti.Min - 1, ti.Min, ti.Max, ti.Max + 1} {
				body := fmt.Sprintf(`{"host":"app-host-01","service":"myapp","secrets":[{"name":"MYAPP_X","type":%q,%q:%d,"rotation":"allowed"}]}`, ti.Type, p, n)
				_, err := ParseRequest([]byte(body), pol())
				ok := p == ti.Parameter && n >= ti.Min && n <= ti.Max
				if (err == nil) != ok {
					t.Errorf("%s with %s %d: %v, want accepted %v", ti.Type, p, n, err, ok)
				}
			}
		}
	}
}
