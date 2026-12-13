// Package manifest parses and emits the layout shared by receipts, seals and approvals (research
// R6): a version line and "key: value" field lines (the manifest, which is what is signed), one
// empty line, an armored SSH signature over the manifest bytes, and nothing after it. UTF-8, LF
// only, no control characters, bounded in size. Each format supplies its own version line and
// field table; the field values' rules belong to the format.
package manifest

import (
	"bytes"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// Field is one manifest field, in the order the format fixes.
type Field struct {
	Key      string
	Required bool
	Check    func(string) error
}

// Spec describes one format.
type Spec struct {
	Kind    string // "receipt", "seal", "approval": used in messages
	Version string // the first line, for example "mintmark-seal/v1"
	MaxSize int    // bytes
	Fields  []Field
}

// Doc is a parsed document: its field values by key (absent optional fields are missing from
// the map), the line each was on, the manifest bytes and the decoded signature.
type Doc struct {
	Values    map[string]string
	Lines     map[string]int
	Manifest  []byte // the signed bytes: the version line through the last field line's LF
	Signature []byte // the decoded SSHSIG blob
}

// Error is a malformed document.
type Error struct {
	Line int // 1-based; 0 when the failure is not on one line
	Msg  string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

// Errorf returns an *Error on line (0 for none).
func Errorf(line int, format string, a ...any) error {
	return &Error{Line: line, Msg: fmt.Sprintf(format, a...)}
}

// Parse parses data strictly as spec describes. Anything outside it fails, naming the line.
func Parse(data []byte, spec Spec) (*Doc, error) {
	fail := Errorf
	if len(data) > spec.MaxSize {
		return nil, fail(0, "%s is larger than %d KiB", spec.Kind, spec.MaxSize>>10)
	}
	if !utf8.Valid(data) {
		return nil, fail(0, "%s is not valid UTF-8", spec.Kind)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, fail(0, "%s does not end in LF", spec.Kind)
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	for i, l := range lines {
		for _, r := range l {
			if unicode.IsControl(r) {
				return nil, fail(i+1, "contains the control character U+%04X (CR, tab and others are not allowed)", r)
			}
		}
	}
	if lines[0] != spec.Version {
		family, _, _ := strings.Cut(spec.Version, "/")
		if strings.HasPrefix(lines[0], family+"/") {
			return nil, fail(1, "unsupported %s version %q", spec.Kind, lines[0])
		}
		return nil, fail(1, "first line is not %s", spec.Version)
	}

	doc := &Doc{Values: map[string]string{}, Lines: map[string]int{}}
	fields := spec.Fields
	next := 0 // index into fields of the next field allowed
	n := 1
	for ; n < len(lines) && lines[n] != ""; n++ {
		ln := n + 1
		key, val, ok := strings.Cut(lines[n], ": ")
		if !ok {
			return nil, fail(ln, "not a 'key: value' line")
		}
		idx := -1
		for i, fd := range fields {
			if fd.Key == key {
				idx = i
			}
		}
		switch {
		case idx < 0:
			return nil, fail(ln, "unknown field %q", key)
		case idx < next && doc.Lines[key] != 0:
			return nil, fail(ln, "field %s repeats", key)
		case idx < next:
			prev, _, _ := strings.Cut(lines[n-1], ": ")
			return nil, fail(ln, "field %s is out of order: it belongs before %s", key, prev)
		}
		for i := next; i < idx; i++ {
			if !fields[i].Required {
				continue
			}
			for _, later := range lines[n+1:] {
				if strings.HasPrefix(later, fields[i].Key+": ") {
					return nil, fail(ln, "field %s is out of order: %s comes first", key, fields[i].Key)
				}
			}
			return nil, fail(ln, "field %s is missing before %s", fields[i].Key, key)
		}
		if strings.HasPrefix(val, " ") {
			return nil, fail(ln, "more than one space after %s:", key)
		}
		if err := fields[idx].Check(val); err != nil {
			return nil, fail(ln, "%s %v", key, err)
		}
		doc.Values[key] = val
		doc.Lines[key] = ln
		next = idx + 1
	}
	for i := next; i < len(fields); i++ {
		if fields[i].Required {
			return nil, fail(n+1, "field %s is missing", fields[i].Key)
		}
	}
	if n >= len(lines) {
		return nil, fail(0, "no empty line and signature after the fields")
	}
	manifestEnd := 0
	for i := 0; i < n; i++ {
		manifestEnd += len(lines[i]) + 1
	}
	doc.Manifest = data[:manifestEnd]
	sig, err := sshsig.Unarmor(data[manifestEnd+1:])
	if err != nil {
		return nil, fail(n+2, "%v", err)
	}
	doc.Signature = sig
	return doc, nil
}

// KV is one field to emit.
type KV struct{ Key, Value string }

// Emit returns the manifest: the version line and one "key: value" line per field, in the order
// given. It does not check the values; Parse does.
func Emit(version string, fields ...KV) []byte {
	var b bytes.Buffer
	b.WriteString(version + "\n")
	for _, f := range fields {
		b.WriteString(f.Key + ": " + f.Value + "\n")
	}
	return b.Bytes()
}

// Assemble returns the whole document: the manifest, one empty line and the armored signature.
func Assemble(manifest, armoredSig []byte) []byte {
	out := make([]byte, 0, len(manifest)+1+len(armoredSig))
	out = append(out, manifest...)
	out = append(out, '\n')
	return append(out, armoredSig...)
}
