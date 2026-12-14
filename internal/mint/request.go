// Package mint parses mint requests and generates the values the minter mints (product spec 4.1,
// 5.2, F3), exactly as specs/003-serve-mint-tokens/contracts/mint-api.md fixes them. Input is
// rejected, never repaired (N3), and no error ever repeats a submitted value: an error names a
// JSON path made only of the contract's own field names and indexes, and a fixed rule.
package mint

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/receipt"
)

// Bounds from section 5.2 and F3.
const (
	MaxBody     = 16384
	MaxSecrets  = 32
	MinSize     = 16
	MaxSize     = 128
	maxNumberIn = 20 // digits read from a number before it is out of bounds anyway
)

// Types of F3.
const (
	TypeBase64       = "base64"
	TypeBase64URL    = "base64url"
	TypeHex          = "hex"
	TypeAlphanumeric = "alphanumeric"
	TypeUUID         = "uuid"
)

// Request is a validated mint request (5.2).
type Request struct {
	Host    string
	Service string
	Secrets []Secret
	DryRun  bool
}

// Secret is one requested secret. Size is bytes or length, by type; 0 for uuid.
type Secret struct {
	Name     string
	Type     string
	Size     int
	Rotation string
	Comment  string
}

// FieldError is a refused request: the JSON path ("secrets[2].name", or "body" for the body as a
// whole) and the rule it breaks. Neither ever holds a submitted value.
type FieldError struct {
	Path string
	Rule string
}

func (e *FieldError) Error() string { return e.Path + ": " + e.Rule }

func refuse(path, rule string) error { return &FieldError{Path: path, Rule: rule} }

var (
	hostRule    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
	serviceRule = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	nameRule    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	integer     = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
)

// sizeKey is the parameter each type takes ("" for none).
var sizeKey = map[string]string{
	TypeBase64: "bytes", TypeBase64URL: "bytes", TypeHex: "bytes", TypeAlphanumeric: "length", TypeUUID: "",
}

// raw is the request as decoded, before the field rules: nil means absent.
type raw struct {
	host, service *string
	secrets       []rawSecret
	haveSecrets   bool
	dryRun        *bool
}

type rawSecret struct {
	name, typ, rotation, comment *string
	bytes, length                *string // the number as written
}

// ParseRequest applies steps 5 and 6 of the contract to body: the JSON structure, then the field
// rules in field order, against the policy's name rules. It returns the first failure. Whether
// the host is in the policy and permitted for the token (step 7) is the caller's.
func ParseRequest(body []byte, p *policy.Policy) (*Request, error) {
	if len(body) > MaxBody {
		return nil, refuse("body", "is larger than 16384 bytes")
	}
	if !utf8.Valid(body) {
		return nil, refuse("body", "is not valid UTF-8")
	}
	if loneSurrogate(body) {
		// encoding/json would quietly turn it into U+FFFD: a repair (N3).
		return nil, refuse("body", "has a \\u escape of a lone surrogate")
	}
	r, err := decode(body)
	if err != nil {
		return nil, err
	}
	return validate(r, p)
}

// decoder walks the body's tokens once, so that duplicate keys, unknown fields, wrong types and
// trailing data are all found with their exact path.
type decoder struct{ d *json.Decoder }

func (d decoder) token() (json.Token, error) {
	t, err := d.d.Token()
	if err != nil {
		return nil, refuse("body", "is not valid JSON")
	}
	return t, nil
}

func decode(body []byte) (*raw, error) {
	d := decoder{json.NewDecoder(bytes.NewReader(body))}
	d.d.UseNumber()
	r := &raw{}
	t, err := d.token()
	if err != nil {
		return nil, err
	}
	if t != json.Delim('{') {
		return nil, refuse("body", "must be one JSON object")
	}
	err = d.object("", func(key, path string) (bool, error) {
		var err error
		switch key {
		case "host":
			r.host, err = d.str(path)
		case "service":
			r.service, err = d.str(path)
		case "dry_run":
			r.dryRun, err = d.boolean(path)
		case "secrets":
			r.haveSecrets = true
			r.secrets, err = d.secrets(path)
		default:
			return false, nil
		}
		return true, err
	})
	if err != nil {
		return nil, err
	}
	if _, err := d.d.Token(); !errors.Is(err, io.EOF) {
		return nil, refuse("body", "has data after the JSON object")
	}
	return r, nil
}

// object reads an object's members after its '{', calling field for each key; field reports
// whether the key is known and reads its value. A key seen twice, or an unknown one, fails.
func (d decoder) object(at string, field func(key, path string) (bool, error)) error {
	where := at
	if where == "" {
		where = "body"
	}
	seen := map[string]bool{}
	for d.d.More() {
		t, err := d.token()
		if err != nil {
			return err
		}
		key, _ := t.(string)
		path := key
		if at != "" {
			path = at + "." + key
		}
		known, err := field(key, path)
		switch {
		case !known:
			return refuse(where, "unknown field")
		case seen[key]:
			return refuse(path, "duplicate key")
		case err != nil:
			return err
		}
		seen[key] = true
	}
	_, err := d.token() // '}'
	return err
}

func (d decoder) str(path string) (*string, error) {
	t, err := d.token()
	if err != nil {
		return nil, err
	}
	s, ok := t.(string)
	if !ok {
		return nil, d.wrongType(t, path, "must be a string")
	}
	return &s, nil
}

func (d decoder) boolean(path string) (*bool, error) {
	t, err := d.token()
	if err != nil {
		return nil, err
	}
	b, ok := t.(bool)
	if !ok {
		return nil, d.wrongType(t, path, "must be true or false")
	}
	return &b, nil
}

func (d decoder) number(path string) (*string, error) {
	t, err := d.token()
	if err != nil {
		return nil, err
	}
	n, ok := t.(json.Number)
	if !ok {
		return nil, d.wrongType(t, path, "must be an integer")
	}
	s := string(n)
	if !integer.MatchString(s) {
		return nil, refuse(path, "must be an integer")
	}
	return &s, nil
}

func (d decoder) secrets(path string) ([]rawSecret, error) {
	t, err := d.token()
	if err != nil {
		return nil, err
	}
	if t != json.Delim('[') {
		return nil, d.wrongType(t, path, "must be a list")
	}
	out := []rawSecret{}
	for i := 0; d.d.More(); i++ {
		if i == MaxSecrets {
			return nil, refuse(path, "must have 1 to 32 entries")
		}
		at := path + "[" + strconv.Itoa(i) + "]"
		t, err := d.token()
		if err != nil {
			return nil, err
		}
		if t != json.Delim('{') {
			return nil, d.wrongType(t, at, "must be an object")
		}
		var s rawSecret
		err = d.object(at, func(key, p string) (bool, error) {
			var err error
			switch key {
			case "name":
				s.name, err = d.str(p)
			case "type":
				s.typ, err = d.str(p)
			case "rotation":
				s.rotation, err = d.str(p)
			case "comment":
				s.comment, err = d.str(p)
			case "bytes":
				s.bytes, err = d.number(p)
			case "length":
				s.length, err = d.number(p)
			default:
				return false, nil
			}
			return true, err
		})
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if _, err := d.token(); err != nil { // ']'
		return nil, err
	}
	return out, nil
}

// wrongType refuses a value of the wrong type. An object or list in its place is still walked
// first, so that malformed JSON inside it is reported as such.
func (d decoder) wrongType(t json.Token, path, rule string) error {
	if t == json.Delim('{') || t == json.Delim('[') {
		if err := d.skip(); err != nil {
			return err
		}
	}
	return refuse(path, rule)
}

// skip reads the rest of an object or list whose opening token was just read.
func (d decoder) skip() error {
	for depth := 1; depth > 0; {
		t, err := d.token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
	return nil
}

// validate applies section 5.2's field rules in field order.
func validate(r *raw, p *policy.Policy) (*Request, error) {
	switch {
	case r.host == nil:
		return nil, refuse("host", "is required")
	case !hostRule.MatchString(*r.host):
		return nil, refuse("host", "must match "+hostRule.String())
	case r.service == nil:
		return nil, refuse("service", "is required")
	case !serviceRule.MatchString(*r.service):
		return nil, refuse("service", "must match "+serviceRule.String())
	case !r.haveSecrets:
		return nil, refuse("secrets", "is required")
	case len(r.secrets) < 1 || len(r.secrets) > MaxSecrets:
		return nil, refuse("secrets", "must have 1 to 32 entries")
	}
	req := &Request{Host: *r.host, Service: *r.service, DryRun: r.dryRun != nil && *r.dryRun}
	prefix := ServicePrefix(req.Service)
	names := map[string]bool{}
	for i, s := range r.secrets {
		at := "secrets[" + strconv.Itoa(i) + "]"
		out, err := validateSecret(s, at, p, prefix, names)
		if err != nil {
			return nil, err
		}
		req.Secrets = append(req.Secrets, out)
	}
	return req, nil
}

func validateSecret(s rawSecret, at string, p *policy.Policy, prefix string, names map[string]bool) (Secret, error) {
	var out Secret
	name := at + ".name"
	switch {
	case s.name == nil:
		return out, refuse(name, "is required")
	case !nameRule.MatchString(*s.name):
		return out, refuse(name, "must match "+nameRule.String())
	case names[*s.name]:
		return out, refuse(name, "duplicate name")
	case strings.HasPrefix(*s.name, "SOPS_"):
		return out, refuse(name, "must not start with SOPS_")
	}
	for _, suf := range p.UnencryptedSuffixes {
		if strings.HasSuffix(*s.name, suf) {
			return out, refuse(name, "must not end with "+suf)
		}
	}
	if p.RequireServicePrefix && !strings.HasPrefix(*s.name, prefix) {
		return out, refuse(name, "must start with "+prefix)
	}
	names[*s.name] = true
	out.Name = *s.name

	switch {
	case s.typ == nil:
		return out, refuse(at+".type", "is required")
	case !knownType(*s.typ):
		return out, refuse(at+".type", "must be one of base64, base64url, hex, alphanumeric, uuid")
	}
	out.Type = *s.typ
	want := sizeKey[out.Type]
	for _, k := range []struct {
		key string
		v   *string
	}{{"bytes", s.bytes}, {"length", s.length}} {
		path := at + "." + k.key
		switch {
		case k.key != want && k.v != nil:
			return out, refuse(path, "is not allowed for type "+out.Type)
		case k.key == want && k.v == nil:
			return out, refuse(path, "is required for type "+out.Type)
		case k.key == want:
			n, ok := bounded(*k.v)
			if !ok {
				return out, refuse(path, fmt.Sprintf("must be %d to %d", MinSize, MaxSize))
			}
			out.Size = n
		}
	}

	switch {
	case s.rotation == nil:
		return out, refuse(at+".rotation", "is required")
	case *s.rotation != receipt.RotationAllowed && *s.rotation != receipt.RotationForbidden:
		return out, refuse(at+".rotation", "must be allowed or forbidden")
	}
	out.Rotation = *s.rotation
	if s.comment != nil {
		if receipt.CheckComment(*s.comment) != nil {
			return out, refuse(at+".comment", "must be 1 to 200 printable characters, with no leading or trailing space")
		}
		out.Comment = *s.comment
	}
	return out, nil
}

func knownType(t string) bool {
	_, ok := sizeKey[t]
	return ok
}

// bounded parses an integer as written and checks it is MinSize to MaxSize.
func bounded(s string) (int, bool) {
	if len(s) > maxNumberIn {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= MinSize && n <= MaxSize
}

// ServicePrefix is the prefix F64 requires of every name: the service in upper case, '-' as '_',
// then '_' (myapp → MYAPP_, my-app → MY_APP_).
func ServicePrefix(service string) string {
	return strings.ToUpper(strings.ReplaceAll(service, "-", "_")) + "_"
}

// loneSurrogate reports whether a JSON string in body has a \u escape of a UTF-16 surrogate that
// is not part of a high-low pair. Outside strings it does nothing; malformed JSON is the
// decoder's to refuse.
func loneSurrogate(b []byte) bool {
	in := false
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '"':
			in = !in
		case c == '\\' && in:
			if i+1 < len(b) && b[i+1] == 'u' {
				u, ok := hex4(b, i+2)
				switch {
				case ok && u >= 0xD800 && u <= 0xDBFF:
					if i+7 < len(b) && b[i+6] == '\\' && b[i+7] == 'u' {
						if l, ok := hex4(b, i+8); ok && l >= 0xDC00 && l <= 0xDFFF {
							i += 11
							continue
						}
					}
					return true
				case ok && u >= 0xDC00 && u <= 0xDFFF:
					return true
				}
			}
			i++ // skip the escaped character
		}
	}
	return false
}

// hex4 reads four hex digits at b[i:].
func hex4(b []byte, i int) (uint16, bool) {
	if i+4 > len(b) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(b[i:i+4]), 16, 16)
	return uint16(n), err == nil
}
