// Package yamlstrict reads the operator's YAML files (policy.yaml, mintmark.yaml) as strictly as
// the policy contract requires (N3): valid UTF-8, LF line endings, one document, and no anchors,
// aliases, merge keys, explicit tags or block scalars anywhere. Nothing is repaired; the first
// problem is returned with its line. Each file's own grammar is its package's business.
package yamlstrict

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Error is a file that breaks the rules, with its line (0 when not on one line).
type Error struct {
	Line int
	Msg  string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

// At returns an Error at n's line.
func At(n *yaml.Node, format string, a ...any) *Error {
	line := 0
	if n != nil {
		line = n.Line
	}
	return &Error{Line: line, Msg: fmt.Sprintf(format, a...)}
}

// Root checks data against the rules and returns its top node. maxText names the size limit in
// the message ("1 MiB").
func Root(data []byte, max int, maxText string) (*yaml.Node, error) {
	switch {
	case len(data) > max:
		return nil, &Error{Msg: "file is larger than " + maxText}
	case !utf8.Valid(data):
		return nil, &Error{Msg: "file is not valid UTF-8"}
	}
	if i := bytes.IndexByte(data, '\r'); i >= 0 {
		return nil, &Error{Line: bytes.Count(data[:i], []byte("\n")) + 1, Msg: "contains a carriage return: use LF line endings"}
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, &Error{Msg: "file is empty"}
		}
		return nil, &Error{Msg: "not valid YAML: " + strings.TrimPrefix(err.Error(), "yaml: ")}
	}
	var second yaml.Node
	if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
		line := second.Line
		if err != nil {
			line = 0
		}
		return nil, &Error{Line: line, Msg: "the file must be one YAML document"}
	}
	if err := checkTree(&doc); err != nil {
		return nil, err
	}
	if len(doc.Content) != 1 {
		return nil, &Error{Msg: "file is empty"}
	}
	return doc.Content[0], nil
}

// checkTree refuses, anywhere in the tree, anchors, aliases, explicit tags, merge keys and block
// scalars, naming the line.
func checkTree(n *yaml.Node) error {
	switch {
	case n.Kind == yaml.AliasNode:
		return At(n, "aliases (*) are not allowed")
	case n.Anchor != "":
		return At(n, "anchors (&) are not allowed")
	case n.Style&yaml.TaggedStyle != 0:
		return At(n, "explicit tags (%s) are not allowed", n.Tag)
	case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		return At(n, "block scalars (| or >) are not allowed: write the value on one line")
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			if k := n.Content[i]; k.Tag == "!!merge" || (k.Kind == yaml.ScalarNode && k.Value == "<<" && k.Style == 0) {
				return At(k, "merge keys (<<) are not allowed")
			}
		}
	}
	for _, c := range n.Content {
		if err := checkTree(c); err != nil {
			return err
		}
	}
	return nil
}

// Mapping returns n's keys, key nodes and values in order, refusing anything but a mapping with
// plain string keys and refusing duplicate keys.
func Mapping(n *yaml.Node, what string) (keys []string, keyNodes, vals []*yaml.Node, err error) {
	if n.Kind != yaml.MappingNode {
		return nil, nil, nil, At(n, "%s must be a mapping", what)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode || k.Tag == "!!null" {
			return nil, nil, nil, At(k, "keys of %s must be plain names", what)
		}
		if seen[k.Value] {
			return nil, nil, nil, At(k, "key %q appears twice in %s", k.Value, what)
		}
		seen[k.Value] = true
		keys = append(keys, k.Value)
		keyNodes = append(keyNodes, k)
		vals = append(vals, n.Content[i+1])
	}
	return keys, keyNodes, vals, nil
}

// Str returns a scalar string as written (plain, single- or double-quoted).
func Str(n *yaml.Node, what string) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return "", At(n, "%s must be a string", what)
	}
	return n.Value, nil
}

// Uint returns a plain, unquoted decimal integer from 1 to max: no sign, no leading zero, no
// '_', no other base.
func Uint(n *yaml.Node, what string, max uint64) (uint64, error) {
	bad := At(n, "%s must be a whole number from 1 to %d, written plainly", what, max)
	if n.Kind != yaml.ScalarNode || n.Style != 0 || n.Value == "" || len(n.Value) > 20 || n.Value[0] == '0' {
		return 0, bad
	}
	var v uint64
	for _, c := range []byte(n.Value) {
		if c < '0' || c > '9' {
			return 0, bad
		}
		d := uint64(c - '0')
		if v > (max-d)/10 {
			return 0, bad
		}
		v = v*10 + d
	}
	return v, nil
}
