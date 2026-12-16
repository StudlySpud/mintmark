// Package receipt parses and emits mintmark/v1 receipts exactly as
// specs/001-receipt-verify-ci/contracts/receipt-format.md fixes them (F11, F12, F13, F45, F61,
// F84). Parse checks the grammar only; the signature is checked by package sshsig.
package receipt

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/StudlySpud/mintmark/internal/manifest"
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
	RequesterID   string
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
type Error = manifest.Error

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
	tokenID    = regexp.MustCompile(`^tok_[A-Za-z0-9]{22}$`)      // requester_id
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
	{"requester_id", true, pattern(tokenID, "a valid token id"),
		func(f *Fields) string { return f.RequesterID }, func(f *Fields, v string) { f.RequesterID = v }},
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

// spec is the receipt's layout and field table for package manifest.
var spec = func() manifest.Spec {
	sp := manifest.Spec{Kind: "receipt", Version: Version, MaxSize: MaxSize}
	for _, fd := range fields {
		sp.Fields = append(sp.Fields, manifest.Field{Key: fd.key, Required: fd.required, Check: fd.check})
	}
	return sp
}()

// Emit returns the manifest for f: the bytes the minter signs. It does not check f; Parse does.
func Emit(f Fields) []byte {
	var kv []manifest.KV
	for _, fd := range fields {
		v := fd.get(&f)
		if !fd.required && v == "" {
			continue
		}
		kv = append(kv, manifest.KV{Key: fd.key, Value: v})
	}
	return manifest.Emit(Version, kv...)
}

// Parse parses a receipt strictly. Anything outside the contract fails, naming the line.
func Parse(data []byte) (*Receipt, error) {
	doc, err := manifest.Parse(data, spec)
	if err != nil {
		return nil, err
	}
	rc := &Receipt{Manifest: doc.Manifest, Signature: doc.Signature}
	for _, fd := range fields {
		if v, ok := doc.Values[fd.key]; ok {
			fd.set(&rc.Fields, v)
		}
	}
	return rc, nil
}

// Value rules shared with seals and approvals, which the contracts define by reference to the
// receipt's.
var (
	// CheckSHA256 accepts 64 lowercase hex characters.
	CheckSHA256 = pattern(hex64, "64 lowercase hex characters")
	// CheckHost accepts a host or minter name.
	CheckHost = pattern(hostName, "a valid host name")
	// CheckOperator accepts an operator's name: the principal of an operator signer entry
	// (F85), under the same rule as a host name.
	CheckOperator = pattern(hostName, "a valid operator name")
	// CheckName accepts a minted secret's variable name.
	CheckName = checkName
	// CheckService accepts a service name.
	CheckService = pattern(tokenName, "a valid service name")
	// CheckTime accepts a UTC time YYYY-MM-DDTHH:MM:SSZ that exists.
	CheckTime = checkTime
	// CheckComment accepts a receipt comment; approvals use it for their reason.
	CheckComment = checkComment
	// CheckRotation accepts allowed or forbidden.
	CheckRotation = checkRotation
)
