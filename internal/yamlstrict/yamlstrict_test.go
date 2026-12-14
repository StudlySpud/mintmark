package yamlstrict

import (
	"errors"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestRoot_Accepts: a plain mapping, with comments, flow style and quoting, is one root node.
func TestRoot_Accepts(t *testing.T) {
	n, err := Root([]byte("# c\na: 1\nb: [x, 'y', \"z\"]\nc: {d: e}\n"), 1<<10, "1 KiB")
	if err != nil || n.Kind != yaml.MappingNode || len(n.Content) != 6 {
		t.Fatalf("%v %v", n, err)
	}
}

// TestRoot_Refused: every shared rule, with its line where it has one.
func TestRoot_Refused(t *testing.T) {
	cases := map[string]struct {
		doc  string
		line int
		msg  string
	}{
		"too large":          {"a: " + strings.Repeat("x", 30) + "\n", 0, "larger than 32 B"},
		"bad UTF-8":          {"a: \xff\n", 0, "not valid UTF-8"},
		"CR on line 2":       {"a: 1\nb: 2\r\n", 2, "carriage return"},
		"empty":              {"", 0, "empty"},
		"only a comment":     {"# nothing\n", 0, "empty"},
		"syntax":             {"a: [\n", 0, "not valid YAML"},
		"second document":    {"a: 1\n---\nb: 2\n", 2, "one YAML document"},
		"bad second doc":     {"a: 1\n---\n[\n", 0, "one YAML document"},
		"anchor":             {"a: &x 1\n", 1, "anchors"},
		"alias":              {"a: &x 1\nb: *x\n", 1, "anchors"},
		"alias alone":        {"b: *x\n", 0, ""},
		"tag":                {"a: !!int 1\n", 1, "explicit tags"},
		"custom tag":         {"a: !mine 1\n", 1, "explicit tags"},
		"merge key":          {"a: {x: 1}\nb:\n  <<: {y: 2}\n", 3, "merge keys"},
		"quoted merge":       {"b:\n  !!merge <<: {y: 2}\n", 2, ""},
		"literal block":      {"a: |\n  x\n", 1, "block scalars"},
		"folded block":       {"a: >\n  x\n", 1, "block scalars"},
		"nested anchor":      {"a:\n  - b: &y 1\n", 2, "anchors"},
		"anchor on mapping":  {"a: &m\n  b: 1\n", 1, "anchors"},
		"anchor on sequence": {"a: &s [1]\n", 1, "anchors"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Root([]byte(c.doc), 32, "32 B")
			if name != "too large" {
				_, err = Root([]byte(c.doc), 1<<10, "1 KiB")
			}
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("got %v, want an *Error", err)
			}
			if !strings.Contains(e.Msg, c.msg) || (c.line > 0 && e.Line != c.line) {
				t.Errorf("got line %d %q, want line %d with %q", e.Line, e.Msg, c.line, c.msg)
			}
		})
	}
	// "<<" quoted is an ordinary key, not a merge.
	if _, err := Root([]byte("'<<': 1\n"), 1<<10, "1 KiB"); err != nil {
		t.Errorf("quoted << refused: %v", err)
	}
}

func node(t *testing.T, doc string) *yaml.Node {
	t.Helper()
	n, err := Root([]byte(doc), 1<<10, "1 KiB")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestMapping: keys in order; a duplicate, a non-scalar or null key, or a non-mapping fails.
func TestMapping(t *testing.T) {
	keys, kn, vals, err := Mapping(node(t, "b: 1\na: 2\n"), "x")
	if err != nil || strings.Join(keys, ",") != "b,a" || kn[1].Line != 2 || vals[1].Value != "2" {
		t.Fatalf("%v %v", keys, err)
	}
	for doc, msg := range map[string]string{
		"a: 1\na: 2\n": `key "a" appears twice in x`,
		"[a]\n":        "x must be a mapping",
		"? [a]\n: 1\n": "keys of x must be plain names",
		"~: 1\n":       "keys of x must be plain names",
		"null: 1\n":    "keys of x must be plain names",
	} {
		if _, _, _, err := Mapping(node(t, doc), "x"); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: %v", doc, err)
		}
	}
}

// TestStr: any scalar as written; null, a list or a mapping fails.
func TestStr(t *testing.T) {
	n := node(t, "a: 'x y'\nb: 12\nc: ~\nd: [1]\n")
	if v, err := Str(n.Content[1], "a"); err != nil || v != "x y" {
		t.Errorf("a: %q %v", v, err)
	}
	if v, err := Str(n.Content[3], "b"); err != nil || v != "12" {
		t.Errorf("b: %q %v", v, err)
	}
	for _, i := range []int{5, 7} {
		if _, err := Str(n.Content[i], "v"); err == nil || !strings.Contains(err.Error(), "v must be a string") {
			t.Errorf("%d: %v", i, err)
		}
	}
}

// TestUint: plain decimals from 1 to max, at the limits; nothing else.
func TestUint(t *testing.T) {
	const max53 = 1<<53 - 1
	get := func(v string, max uint64) (uint64, error) {
		n := node(t, "a: "+v+"\n").Content[1]
		return Uint(n, "a", max)
	}
	for _, c := range []struct {
		v    string
		max  uint64
		want uint64
	}{
		{"1", 1, 1}, {"9", 10, 9}, {"10", 10, 10}, {"9007199254740991", max53, max53},
		{"18446744073709551615", ^uint64(0), ^uint64(0)},
	} {
		if got, err := get(c.v, c.max); err != nil || got != c.want {
			t.Errorf("%s (max %d): %d %v", c.v, c.max, got, err)
		}
	}
	for _, c := range []struct {
		v   string
		max uint64
	}{
		{"0", 10}, {"11", 10}, {"9007199254740992", max53}, {"18446744073709551616", ^uint64(0)},
		{"99999999999999999999", ^uint64(0)}, {"100000000000000000000", ^uint64(0)},
		{"-1", 10}, {"+1", 10}, {"01", 10}, {"1_0", 100}, {"0x1", 10}, {"0o7", 10}, {"1.0", 10}, {"1e1", 100},
		{`"5"`, 10}, {"'5'", 10}, {"[5]", 10}, {"~", 10}, {"''", 10}, {".inf", 10},
	} {
		if got, err := get(c.v, c.max); err == nil {
			t.Errorf("%s (max %d) accepted as %d", c.v, c.max, got)
		} else if !strings.Contains(err.Error(), "a must be a whole number from 1 to") {
			t.Errorf("%s: %v", c.v, err)
		}
	}
}
