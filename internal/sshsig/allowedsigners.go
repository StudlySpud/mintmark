package sshsig

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// MaxAllowedSignersSize bounds an allowed_signers file (research R10).
const MaxAllowedSignersSize = 1 << 20

// Signer is one entry of an allowed_signers file.
type Signer struct {
	Line        int // 1-based line number
	Principals  []string
	PublicKey   ssh.PublicKey
	Namespaces  []string  // nil: any namespace
	ValidAfter  time.Time // zero: no lower bound
	ValidBefore time.Time // zero: no upper bound
	Comment     string    // everything after the key, as written; "" when none
}

// HasPrincipal reports whether p is exactly one of the entry's principals.
func (s *Signer) HasPrincipal(p string) bool {
	for _, q := range s.Principals {
		if q == p {
			return true
		}
	}
	return false
}

// PermitsNamespace reports whether the entry allows signatures in namespace ns.
func (s *Signer) PermitsNamespace(ns string) bool {
	if s.Namespaces == nil {
		return true
	}
	for _, n := range s.Namespaces {
		if n == ns {
			return true
		}
	}
	return false
}

// ValidAt reports whether t is within the entry's validity, bounds included, as ssh-keygen
// evaluates it.
func (s *Signer) ValidAt(t time.Time) bool {
	t = t.Truncate(time.Second)
	if !s.ValidAfter.IsZero() && t.Before(s.ValidAfter) {
		return false
	}
	if !s.ValidBefore.IsZero() && t.After(s.ValidBefore) {
		return false
	}
	return true
}

// ParseError is a malformed or unsupported allowed_signers line.
type ParseError struct {
	File string // the kind of file, as an operator knows it: "allowed_signers" or "operator_signers"
	Line int
	Msg  string
}

func (e *ParseError) Error() string {
	file := e.File
	if file == "" {
		file = "allowed_signers"
	}
	if e.Line == 0 {
		return file + ": " + e.Msg
	}
	return fmt.Sprintf("%s line %d: %s", file, e.Line, e.Msg)
}

// ParseAllowedSigners parses the minter's allowed_signers file: the strict subset of OpenSSH's
// allowed_signers format of ParseSigners, with keys of ReceiptKeyTypes only.
func ParseAllowedSigners(data []byte) ([]Signer, error) {
	return ParseSigners(data, ReceiptKeyTypes)
}

// ParseOperatorSigners parses an operator signers file: the same subset, with keys of
// OperatorKeyTypes (F39).
func ParseOperatorSigners(data []byte) ([]Signer, error) {
	ss, err := ParseSigners(data, OperatorKeyTypes)
	var pe *ParseError
	if errors.As(err, &pe) {
		pe.File = "operator_signers"
	}
	return ss, err
}

// ParseSigners parses a strict subset of OpenSSH's allowed_signers format (research R5): blank
// and # comment lines; entries of comma-separated principals, optional options (namespaces=,
// valid-after=, valid-before=), a key of one of keyTypes and an optional comment. Wildcard
// principals and namespaces, cert-authority, any other option, any other key type and times
// without a trailing Z (UTC) are refused, naming the line.
func ParseSigners(data []byte, keyTypes []string) ([]Signer, error) {
	if len(data) > MaxAllowedSignersSize {
		return nil, &ParseError{Msg: "file is larger than 1 MiB"}
	}
	var signers []Signer
	for i, text := range strings.Split(string(data), "\n") {
		n := i + 1
		fail := func(format string, a ...any) error {
			return &ParseError{Line: n, Msg: fmt.Sprintf(format, a...)}
		}
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if strings.ContainsAny(text, "\r\x00") {
			return nil, fail("contains a carriage return or NUL")
		}
		if text[0] == ' ' || text[0] == '\t' {
			return nil, fail("starts with whitespace")
		}
		fields, err := splitFields(text)
		if err != nil {
			return nil, fail("%v", err)
		}
		if len(fields) < 3 {
			return nil, fail("expected principals, options (optional), key type and key")
		}
		s := Signer{Line: n}
		for _, p := range strings.Split(fields[0], ",") {
			if p == "" || strings.ContainsAny(p, `*?!"`) {
				return nil, fail("principal %q is empty, quoted or a pattern", p)
			}
			s.Principals = append(s.Principals, p)
		}
		rest := fields[1:]
		if !looksLikeKeyType(rest[0]) {
			if err := parseOptions(rest[0], &s); err != nil {
				return nil, fail("%v", err)
			}
			rest = rest[1:]
		}
		if len(rest) < 2 {
			return nil, fail("missing key")
		}
		if !slices.Contains(keyTypes, rest[0]) {
			return nil, fail("key type %q is not supported: only %s", rest[0], strings.Join(keyTypes, ", "))
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(rest[1])
		if err != nil {
			return nil, fail("key is not valid base64")
		}
		if err := CheckSupported(rest[0]); err != nil {
			return nil, fail("%v", err)
		}
		key, err := ssh.ParsePublicKey(raw)
		if err != nil || key.Type() != rest[0] {
			return nil, fail("key is not a valid %s key", rest[0])
		}
		s.PublicKey = key
		if len(rest) > 2 {
			// The comment as written: everything after the key and the blanks that follow it.
			s.Comment = afterFields(text, len(fields)-len(rest)+2)
		}
		signers = append(signers, s)
	}
	return signers, nil
}

func looksLikeKeyType(f string) bool {
	return strings.HasPrefix(f, "ssh-") || strings.HasPrefix(f, "ecdsa-") || strings.HasPrefix(f, "sk-")
}

// afterFields returns s after its first n fields (as splitFields counts them) and the blanks
// after them.
func afterFields(s string, n int) string {
	quoted, inField := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		blank := (c == ' ' || c == '\t') && !quoted
		if c == '"' {
			quoted = !quoted
		}
		switch {
		case !blank && !inField:
			if n == 0 {
				return s[i:]
			}
			inField = true
		case blank && inField:
			inField = false
			n--
		}
	}
	return ""
}

// splitFields splits on runs of spaces and tabs outside double quotes.
func splitFields(s string) ([]string, error) {
	var fields []string
	var cur strings.Builder
	quoted := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			quoted = !quoted
			cur.WriteByte(c)
		case (c == ' ' || c == '\t') && !quoted:
			if cur.Len() > 0 {
				fields = append(fields, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if quoted {
		return nil, fmt.Errorf("unterminated quote")
	}
	if cur.Len() > 0 {
		fields = append(fields, cur.String())
	}
	return fields, nil
}

// parseOptions parses comma-separated options, commas inside quotes included in the value.
func parseOptions(opts string, s *Signer) error {
	var list []string
	var cur strings.Builder
	quoted := false
	for i := 0; i < len(opts); i++ {
		c := opts[i]
		switch {
		case c == '"':
			quoted = !quoted
			cur.WriteByte(c)
		case c == ',' && !quoted:
			list = append(list, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	list = append(list, cur.String())
	seen := map[string]bool{}
	for _, o := range list {
		name, val, hasVal := strings.Cut(o, "=")
		if seen[name] {
			return fmt.Errorf("option %s given twice", name)
		}
		seen[name] = true
		switch {
		case name == "cert-authority":
			return fmt.Errorf("cert-authority is not supported: v1 uses no certificates")
		case name == "namespaces" && hasVal:
			v, err := unquote(val)
			if err != nil {
				return fmt.Errorf("namespaces: %v", err)
			}
			for _, ns := range strings.Split(v, ",") {
				if ns == "" || strings.ContainsAny(ns, `*?!`) {
					return fmt.Errorf("namespace %q is empty or a pattern", ns)
				}
				s.Namespaces = append(s.Namespaces, ns)
			}
		case (name == "valid-after" || name == "valid-before") && hasVal:
			v, err := unquote(val)
			if err != nil {
				return fmt.Errorf("%s: %v", name, err)
			}
			t, err := parseTime(v)
			if err != nil {
				return fmt.Errorf("%s: %v", name, err)
			}
			if name == "valid-after" {
				s.ValidAfter = t
			} else {
				s.ValidBefore = t
			}
		default:
			return fmt.Errorf("unknown option %q", o)
		}
	}
	if !s.ValidAfter.IsZero() && !s.ValidBefore.IsZero() && !s.ValidBefore.After(s.ValidAfter) {
		return fmt.Errorf("valid-before is not after valid-after")
	}
	return nil
}

// unquote removes the double quotes OpenSSH requires around an option's value.
func unquote(v string) (string, error) {
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return "", fmt.Errorf("value must be in double quotes")
	}
	v = v[1 : len(v)-1]
	if strings.Contains(v, `"`) {
		return "", fmt.Errorf("stray double quote")
	}
	return v, nil
}

// parseTime parses YYYYMMDD, YYYYMMDDHHMM or YYYYMMDDHHMMSS followed by Z, in UTC. ssh-keygen
// reads a time without Z in the local time zone; that is refused so that a verdict does not
// depend on the machine's zone.
func parseTime(v string) (time.Time, error) {
	digits, ok := strings.CutSuffix(v, "Z")
	if !ok {
		return time.Time{}, fmt.Errorf("time %q must end in Z (UTC)", v)
	}
	layouts := map[int]string{8: "20060102", 12: "200601021504", 14: "20060102150405"}
	layout, ok := layouts[len(digits)]
	if !ok || strings.Trim(digits, "0123456789") != "" {
		return time.Time{}, fmt.Errorf("time %q is not YYYYMMDD[HHMM[SS]]Z", v)
	}
	t, err := time.ParseInLocation(layout, digits, time.UTC)
	if err != nil || t.Year() < 1970 {
		return time.Time{}, fmt.Errorf("time %q is not a valid date", v)
	}
	return t, nil
}
