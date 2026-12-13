// Package sopsfile recognises SOPS-encrypted files, strictly parses dotenv ones and computes
// their content hash (F12, F65), as fixed by specs/001-receipt-verify-ci/contracts/secret-file.md.
//
// Nothing here decrypts. Error messages name keys, line numbers and the rule broken, never a
// value (N2).
package sopsfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/recipient"
)

// Bounds (research R10).
const (
	MaxFileSize   = 1 << 20 // a secret file
	MaxLineLength = 64 << 10
	MaxRecipients = 64
)

// Format is what Detect found.
type Format string

const (
	// NotSOPS is a file SOPS did not write.
	NotSOPS Format = ""
	// Dotenv is a SOPS dotenv file.
	Dotenv Format = "dotenv"
	// Other is a SOPS file in another format: YAML, JSON, INI or binary.
	Other Format = "other"
)

// Check ids, as in the verifier's check list (verify-cli contract).
const (
	CheckLineEndings = "line-endings"
	CheckParse       = "parse"
)

// Error is a strict-parsing failure.
type Error struct {
	Check string // CheckLineEndings or CheckParse
	Path  string
	Line  int // 1-based; 0 when the failure is not on one line
	Msg   string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s:%d: %s", e.Path, e.Line, e.Msg)
	}
	return fmt.Sprintf("%s: %s", e.Path, e.Msg)
}

// Recipient is one sops_age__list_N entry.
type Recipient struct {
	Index     int
	Recipient string
	Kind      recipient.Kind
	Enc       string
}

// File is a strictly parsed dotenv secret file.
type File struct {
	Path               string
	ContentLines       []string // non-recipient lines, in order, each without its LF
	ContentHash        string   // lowercase hex SHA-256 of ContentLines, each with its LF
	Variables          []string // content keys, in order
	Recipients         []Recipient
	RecipientSet       []string // the recipient strings, sorted
	RecipientLinesHash string   // lowercase hex SHA-256 of the recipient lines, in order
}

// Detect reports whether data is a file SOPS wrote, and in which format (research R9). It errs
// towards "is a SOPS file": a false match costs a clear error, never a missed file.
// DetectParts is Detect for a file read in two bounded parts: its head, and the tail of a file
// too long to keep whole. SOPS writes its metadata at the end of a file, so a large SOPS file is
// recognised by its tail. gap says bytes between the two were skipped; the parts are then
// joined with a line break, so no marker is made up across the gap.
func DetectParts(head, tail []byte, gap bool) Format {
	if tail == nil {
		return Detect(head)
	}
	sample := append(append([]byte{}, head...), tail...)
	if gap {
		sample = append(append(append([]byte{}, head...), '\n'), tail...)
	}
	return Detect(sample)
}

func Detect(data []byte) Format {
	if !bytes.Contains(data, []byte("ENC[AES256_GCM,")) {
		return NotSOPS
	}
	other := false
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		switch {
		case bytes.HasPrefix(line, []byte("sops_mac=")):
			return Dotenv
		case string(line) == "sops:", string(line) == "[sops]":
			other = true
		}
	}
	if other || bytes.Contains(data, []byte(`"sops"`)) {
		return Other
	}
	return NotSOPS
}

var (
	recipientKey = regexp.MustCompile(`^sops_age__list_(0|[1-9][0-9]*)__map_(recipient|enc)$`)
	contentKey   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	encValue     = regexp.MustCompile(`^ENC\[AES256_GCM,data:([A-Za-z0-9+/]*={0,2}),iv:([A-Za-z0-9+/]+={0,2}),tag:([A-Za-z0-9+/]+={0,2}),type:(str|comment)\]$`)
	sealedKey    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	versionValue = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	timeValue    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
	ageArmorBody = regexp.MustCompile(`^(?:[A-Za-z0-9+/=]|\\n)+$`)
)

const (
	ageArmorBegin = `-----BEGIN AGE ENCRYPTED FILE-----\n`
	ageArmorEnd   = `\n-----END AGE ENCRYPTED FILE-----\n`
)

// Metadata keys for SOPS 3.13.3 (research R3). A test runs the pinned sops and fails if it
// writes a sops_ key outside these classes (FR-007).
var (
	requiredMeta  = []string{"sops_version", "sops_mac", "sops_lastmodified"}
	permittedMeta = map[string]bool{"sops_unencrypted_suffix": true}
	refusedMeta   = map[string]string{
		"sops_encrypted_suffix":          "partial encryption (encrypted_suffix) is not allowed",
		"sops_unencrypted_regex":         "partial encryption (unencrypted_regex) is not allowed",
		"sops_encrypted_regex":           "partial encryption (encrypted_regex) is not allowed",
		"sops_unencrypted_comment_regex": "partial encryption (unencrypted_comment_regex) is not allowed",
		"sops_encrypted_comment_regex":   "partial encryption (encrypted_comment_regex) is not allowed",
		"sops_mac_only_encrypted":        "mac_only_encrypted is not allowed: the MAC must cover every value",
		"sops_shamir_threshold":          "key groups (shamir_threshold) are not supported",
	}
	refusedMetaPrefix = []struct{ prefix, msg string }{
		{"sops_pgp__", "PGP keys are not supported: only age recipients"},
		{"sops_kms__", "AWS KMS keys are not supported: only age recipients"},
		{"sops_gcp_kms__", "GCP KMS keys are not supported: only age recipients"},
		{"sops_azure_kv__", "Azure Key Vault keys are not supported: only age recipients"},
		{"sops_hc_vault__", "HashiCorp Vault keys are not supported: only age recipients"},
		{"sops_hckms__", "HuaweiCloud KMS keys are not supported: only age recipients"},
		{"sops_key_groups__", "key groups are not supported"},
	}
)

type line struct {
	n          int // 1-based
	text, key  string
	value      string
	recipient  bool
	contentKey bool
	comment    bool // an encrypted comment, in a sealed file only
}

// Parse strictly parses a minted dotenv secret file. The checks run in the contract's order
// (bounds, line endings, line syntax, keys, values, recipients) and the first failure is
// returned.
func Parse(path string, data []byte) (*File, error) {
	return parse(path, data, false)
}

// ParseSealed strictly parses a hand-written (sealed) dotenv file (research R7): as Parse, except
// that a comment line that is "#" followed by an encrypted ENC[...,type:comment] value, as sops
// edit writes one, is accepted and is part of the content hash, and variable names follow the environment-variable rule
// ^[A-Za-z_][A-Za-z0-9_]{0,127}$. A plaintext comment still fails.
func ParseSealed(path string, data []byte) (*File, error) {
	return parse(path, data, true)
}

func parse(path string, data []byte, sealed bool) (*File, error) {
	fail := func(check string, n int, format string, a ...any) error {
		return &Error{Check: check, Path: path, Line: n, Msg: fmt.Sprintf(format, a...)}
	}

	// Bounds.
	if len(data) > MaxFileSize {
		return nil, fail(CheckParse, 0, "file is larger than 1 MiB")
	}
	if len(data) == 0 {
		return nil, fail(CheckParse, 0, "file is empty")
	}
	texts := strings.Split(string(data), "\n")
	for i, t := range texts {
		if len(t) > MaxLineLength {
			return nil, fail(CheckParse, i+1, "line is longer than 64 KiB")
		}
	}

	// Line endings.
	if i := bytes.IndexByte(data, '\r'); i >= 0 {
		return nil, fail(CheckLineEndings, bytes.Count(data[:i], []byte("\n"))+1,
			"carriage return (CR) found: the file must have LF line endings")
	}
	if data[len(data)-1] != '\n' {
		return nil, fail(CheckLineEndings, len(texts), "the last line does not end in LF")
	}
	texts = texts[:len(texts)-1]

	// Line syntax.
	lines := make([]line, len(texts))
	for i, t := range texts {
		n := i + 1
		switch {
		case t == "":
			return nil, fail(CheckParse, n, "empty line")
		case strings.HasPrefix(t, "#") && sealed && validEncType(t[1:], "comment"):
			lines[i] = line{n: n, text: t, comment: true}
			continue
		case strings.HasPrefix(t, "#") && sealed:
			return nil, fail(CheckParse, n, "comment line that is not encrypted: write comments with sops edit, which encrypts them")
		case strings.HasPrefix(t, "#"):
			return nil, fail(CheckParse, n, "comment line")
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok || k == "" {
			return nil, fail(CheckParse, n, "line is not KEY=VALUE")
		}
		lines[i] = line{n: n, text: t, key: k, value: v}
	}

	// Keys.
	seen := map[string]int{}
	for i := range lines {
		l := &lines[i]
		if l.comment {
			continue
		}
		if prev, dup := seen[l.key]; dup {
			return nil, fail(CheckParse, l.n, "key %s repeats line %d", l.key, prev)
		}
		seen[l.key] = l.n
		if !strings.HasPrefix(l.key, "sops_") {
			if !contentKey.MatchString(l.key) || (sealed && !sealedKey.MatchString(l.key)) {
				return nil, fail(CheckParse, l.n, "key is not a valid variable name")
			}
			l.contentKey = true
			continue
		}
		switch class, msg := metaClass(l.key); class {
		case metaRecipient:
			l.recipient = true
		case metaRefused:
			return nil, fail(CheckParse, l.n, "%s: %s", l.key, msg)
		case metaUnknown:
			return nil, fail(CheckParse, l.n, "unknown SOPS metadata key %s", l.key)
		}
	}
	for _, k := range requiredMeta {
		if _, ok := seen[k]; !ok {
			return nil, fail(CheckParse, 0, "missing SOPS metadata key %s", k)
		}
	}

	// Values.
	var variables []string
	for _, l := range lines {
		switch {
		case l.contentKey:
			if !validEncType(l.value, "str") {
				return nil, fail(CheckParse, l.n, "value of %s is not a SOPS-encrypted string", l.key)
			}
			variables = append(variables, l.key)
		case l.key == "sops_mac":
			if !validEncType(l.value, "str") {
				return nil, fail(CheckParse, l.n, "sops_mac is not a SOPS-encrypted string")
			}
		case l.key == "sops_version":
			if !versionValue.MatchString(l.value) {
				return nil, fail(CheckParse, l.n, "sops_version is not a version number")
			}
		case l.key == "sops_lastmodified":
			if _, err := time.Parse(time.RFC3339, l.value); err != nil || !timeValue.MatchString(l.value) {
				return nil, fail(CheckParse, l.n, "sops_lastmodified is not a UTC time")
			}
		case l.key == "sops_unencrypted_suffix":
			if l.value != "_unencrypted" {
				return nil, fail(CheckParse, l.n, "sops_unencrypted_suffix is not _unencrypted")
			}
		}
	}
	if len(variables) == 0 {
		return nil, fail(CheckParse, 0, "no variables")
	}

	// Recipients.
	type pair struct {
		rcpt, enc         *line
		rcptLine, encLine int
	}
	pairs := map[int]*pair{}
	maxIndex := -1
	for i := range lines {
		l := &lines[i]
		if !l.recipient {
			continue
		}
		m := recipientKey.FindStringSubmatch(l.key)
		idx, err := strconv.Atoi(m[1])
		if err != nil || idx >= MaxRecipients {
			return nil, fail(CheckParse, l.n, "more than %d recipients", MaxRecipients)
		}
		p := pairs[idx]
		if p == nil {
			p = &pair{}
			pairs[idx] = p
		}
		if m[2] == "recipient" {
			p.rcpt = l
		} else {
			p.enc = l
		}
		maxIndex = max(maxIndex, idx)
	}
	if len(pairs) == 0 {
		return nil, fail(CheckParse, 0, "no age recipients")
	}
	f := &File{Path: path, Variables: variables}
	set := map[string]int{}
	for idx := 0; idx <= maxIndex; idx++ {
		p := pairs[idx]
		switch {
		case p == nil:
			return nil, fail(CheckParse, 0, "recipient %d is missing: recipients must be numbered from 0 without gaps", idx)
		case p.rcpt == nil:
			return nil, fail(CheckParse, p.enc.n, "sops_age__list_%d__map_recipient is missing", idx)
		case p.enc == nil:
			return nil, fail(CheckParse, p.rcpt.n, "sops_age__list_%d__map_enc is missing", idx)
		}
		kind, err := recipient.Parse(p.rcpt.value)
		if err != nil {
			return nil, fail(CheckParse, p.rcpt.n, "recipient %d: %v", idx, err)
		}
		if prev, dup := set[p.rcpt.value]; dup {
			return nil, fail(CheckParse, p.rcpt.n, "recipient %d repeats recipient %d", idx, prev)
		}
		set[p.rcpt.value] = idx
		if !validAgeArmor(p.enc.value) {
			return nil, fail(CheckParse, p.enc.n, "sops_age__list_%d__map_enc is not an armored age file", idx)
		}
		f.Recipients = append(f.Recipients, Recipient{Index: idx, Recipient: p.rcpt.value, Kind: kind, Enc: p.enc.value})
		f.RecipientSet = append(f.RecipientSet, p.rcpt.value)
	}
	sort.Strings(f.RecipientSet)

	// Hash.
	content, rcpts := sha256.New(), sha256.New()
	for _, l := range lines {
		if l.recipient {
			rcpts.Write([]byte(l.text + "\n"))
			continue
		}
		content.Write([]byte(l.text + "\n"))
		f.ContentLines = append(f.ContentLines, l.text)
	}
	f.ContentHash = hex.EncodeToString(content.Sum(nil))
	f.RecipientLinesHash = hex.EncodeToString(rcpts.Sum(nil))
	return f, nil
}

// ContentHash parses data strictly and returns its content hash.
func ContentHash(path string, data []byte) (string, error) {
	f, err := Parse(path, data)
	if err != nil {
		return "", err
	}
	return f.ContentHash, nil
}

// validEncType reports whether v is ENC[AES256_GCM,...,type:<typ>] with well-formed base64
// parts: a 32-byte IV and a 16-byte tag, as SOPS writes them.
func validEncType(v, typ string) bool {
	m := encValue.FindStringSubmatch(v)
	if m == nil || m[4] != typ {
		return false
	}
	if _, err := base64.StdEncoding.Strict().DecodeString(m[1]); err != nil {
		return false
	}
	iv, err := base64.StdEncoding.Strict().DecodeString(m[2])
	if err != nil || len(iv) != 32 {
		return false
	}
	tag, err := base64.StdEncoding.Strict().DecodeString(m[3])
	return err == nil && len(tag) == 16
}

// validAgeArmor reports whether v is an armored age file as the SOPS dotenv store writes it,
// with its newlines escaped as \n.
func validAgeArmor(v string) bool {
	if !strings.HasPrefix(v, ageArmorBegin) || !strings.HasSuffix(v, ageArmorEnd) ||
		len(v) <= len(ageArmorBegin)+len(ageArmorEnd) {
		return false
	}
	return ageArmorBody.MatchString(v[len(ageArmorBegin) : len(v)-len(ageArmorEnd)])
}

// Classes of sops_ metadata keys (research R3).
const (
	metaRequired  = "required"
	metaPermitted = "permitted"
	metaRecipient = "recipient"
	metaRefused   = "refused"
	metaUnknown   = "unknown"
)

// metaClass classifies a key starting sops_, with the message for a refused one.
func metaClass(key string) (class, msg string) {
	switch {
	case recipientKey.MatchString(key):
		return metaRecipient, ""
	case contains(requiredMeta, key):
		return metaRequired, ""
	case permittedMeta[key]:
		return metaPermitted, ""
	}
	if msg, ok := refusedMeta[key]; ok {
		return metaRefused, msg
	}
	for _, r := range refusedMetaPrefix {
		if strings.HasPrefix(key, r.prefix) {
			return metaRefused, r.msg
		}
	}
	return metaUnknown, ""
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
