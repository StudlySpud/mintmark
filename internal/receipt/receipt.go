// Package receipt parses and emits mintmark/v1 receipts exactly as
// specs/001-receipt-verify-ci/contracts/receipt-format.md fixes them (F11, F12, F13, F45, F61,
// F84). Parse checks the grammar only; the signature is checked by package sshsig.
package receipt

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// Version is the receipt's first line, and the signature namespace.
const Version = "mintmark/v1"

// MaxSize bounds a receipt (research R10).
const MaxSize = 8 << 10

// TimeLayout is the format of minted_at.
const TimeLayout = "2006-01-02T15:04:05Z"

// Rotation values (F44, F45).
const (
	RotationAllowed   = "allowed"
	RotationForbidden = "forbidden"
)

// Fields are a receipt's fields, in manifest order.
type Fields struct {
	ContentSHA256 string
	Name          string
	Service       string
	MintedFor     string
	Rotation      string
	Requester     string
	MintedBy      string
	RequestID     string
	MintedAt      time.Time
	Comment       string // optional: empty means no comment line
}

// Receipt is a parsed receipt.
type Receipt struct {
	Fields
	Manifest  []byte // the signed bytes: the header line through the last field line's LF
	Signature []byte // the decoded SSHSIG blob
}

// Error is a malformed receipt.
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

type field struct {
	key      string
	required bool
	check    func(string) error
	get      func(*Fields) string
	set      func(*Fields, string)
}

var (
	hex64      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	varName    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	tokenName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)  // service, requester
	hostName   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`) // minted_for, minted_by
	uuidV4     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	timeFormat = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

func pattern(re *regexp.Regexp, what string) func(string) error {
	return func(v string) error {
		if !re.MatchString(v) {
			return errors.New("is not " + what)
		}
		return nil
	}
}

var fields = []field{
	{"content_sha256", true, pattern(hex64, "64 lowercase hex characters"),
		func(f *Fields) string { return f.ContentSHA256 }, func(f *Fields, v string) { f.ContentSHA256 = v }},
	{"name", true, checkName,
		func(f *Fields) string { return f.Name }, func(f *Fields, v string) { f.Name = v }},
	{"service", true, pattern(tokenName, "a valid service name"),
		func(f *Fields) string { return f.Service }, func(f *Fields, v string) { f.Service = v }},
	{"minted_for", true, pattern(hostName, "a valid host name"),
		func(f *Fields) string { return f.MintedFor }, func(f *Fields, v string) { f.MintedFor = v }},
	{"rotation", true, checkRotation,
		func(f *Fields) string { return f.Rotation }, func(f *Fields, v string) { f.Rotation = v }},
	{"requester", true, pattern(tokenName, "a valid token name"),
		func(f *Fields) string { return f.Requester }, func(f *Fields, v string) { f.Requester = v }},
	{"minted_by", true, pattern(hostName, "a valid minter name"),
		func(f *Fields) string { return f.MintedBy }, func(f *Fields, v string) { f.MintedBy = v }},
	{"request_id", true, pattern(uuidV4, "a lowercase version 4 UUID"),
		func(f *Fields) string { return f.RequestID }, func(f *Fields, v string) { f.RequestID = v }},
	{"minted_at", true, checkTime,
		func(f *Fields) string { return f.MintedAt.UTC().Format(TimeLayout) },
		func(f *Fields, v string) { f.MintedAt, _ = time.Parse(TimeLayout, v) }},
	{"comment", false, checkComment,
		func(f *Fields) string { return f.Comment }, func(f *Fields, v string) { f.Comment = v }},
}

func checkName(v string) error {
	switch {
	case !varName.MatchString(v):
		return errors.New("is not a valid variable name")
	case strings.HasPrefix(v, "SOPS_"):
		return errors.New("starts with SOPS_")
	case strings.HasSuffix(v, "_unencrypted"):
		return errors.New("ends with _unencrypted")
	}
	return nil
}

func checkRotation(v string) error {
	if v != RotationAllowed && v != RotationForbidden {
		return errors.New("is not allowed or forbidden")
	}
	return nil
}

func checkTime(v string) error {
	t, err := time.Parse(TimeLayout, v)
	if err != nil || !timeFormat.MatchString(v) || t.Format(TimeLayout) != v {
		return errors.New("is not a UTC time YYYY-MM-DDTHH:MM:SSZ")
	}
	return nil
}

// checkComment: 1 to 200 characters, graphic characters and the ASCII space, no format
// characters (Cf, which include bidirectional overrides), no leading or trailing space.
func checkComment(v string) error {
	if n := utf8.RuneCountInString(v); n < 1 || n > 200 {
		return errors.New("is not 1 to 200 characters")
	}
	for _, r := range v {
		if unicode.Is(unicode.Cf, r) || (!unicode.IsGraphic(r) && r != ' ') {
			return fmt.Errorf("contains the character U+%04X, which is not allowed", r)
		}
	}
	first, _ := utf8.DecodeRuneInString(v)
	last, _ := utf8.DecodeLastRuneInString(v)
	if unicode.IsSpace(first) || unicode.IsSpace(last) {
		return errors.New("starts or ends with a space")
	}
	return nil
}

// Emit returns the manifest for f: the bytes the minter signs. It does not check f; Parse does.
func Emit(f Fields) []byte {
	var b bytes.Buffer
	b.WriteString(Version + "\n")
	for _, fd := range fields {
		v := fd.get(&f)
		if !fd.required && v == "" {
			continue
		}
		b.WriteString(fd.key + ": " + v + "\n")
	}
	return b.Bytes()
}

// Parse parses a receipt strictly. Anything outside the contract fails, naming the line.
func Parse(data []byte) (*Receipt, error) {
	fail := func(line int, format string, a ...any) error {
		return &Error{Line: line, Msg: fmt.Sprintf(format, a...)}
	}
	if len(data) > MaxSize {
		return nil, fail(0, "receipt is larger than 8 KiB")
	}
	if !utf8.Valid(data) {
		return nil, fail(0, "receipt is not valid UTF-8")
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, fail(0, "receipt does not end in LF")
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	for i, l := range lines {
		for _, r := range l {
			if unicode.IsControl(r) {
				return nil, fail(i+1, "contains the control character U+%04X (CR, tab and others are not allowed)", r)
			}
		}
	}
	if lines[0] != Version {
		if strings.HasPrefix(lines[0], "mintmark/") {
			return nil, fail(1, "unsupported receipt version %q", lines[0])
		}
		return nil, fail(1, "first line is not %s", Version)
	}

	rc := &Receipt{}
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
			if fd.key == key {
				idx = i
			}
		}
		switch {
		case idx < 0:
			return nil, fail(ln, "unknown field %q", key)
		case idx < next:
			return nil, fail(ln, "field %s repeats", key)
		}
		for i := next; i < idx; i++ {
			if !fields[i].required {
				continue
			}
			for _, later := range lines[n+1:] {
				if strings.HasPrefix(later, fields[i].key+": ") {
					return nil, fail(ln, "field %s is out of order: %s comes first", key, fields[i].key)
				}
			}
			return nil, fail(ln, "field %s is missing before %s", fields[i].key, key)
		}
		if strings.HasPrefix(val, " ") {
			return nil, fail(ln, "more than one space after %s:", key)
		}
		if err := fields[idx].check(val); err != nil {
			return nil, fail(ln, "%s %v", key, err)
		}
		fields[idx].set(&rc.Fields, val)
		next = idx + 1
	}
	for i := next; i < len(fields); i++ {
		if fields[i].required {
			return nil, fail(n+1, "field %s is missing", fields[i].key)
		}
	}
	if n >= len(lines) {
		return nil, fail(0, "no empty line and signature after the fields")
	}
	manifestEnd := 0
	for i := 0; i < n; i++ {
		manifestEnd += len(lines[i]) + 1
	}
	rc.Manifest = data[:manifestEnd]
	sig, err := sshsig.Unarmor(data[manifestEnd+1:])
	if err != nil {
		return nil, fail(n+2, "%v", err)
	}
	rc.Signature = sig
	return rc, nil
}
