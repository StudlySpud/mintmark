package sopsfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"reflect"
	"sort"
	"strings"

	"github.com/getsops/sops/v3"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	sopsini "github.com/getsops/sops/v3/stores/ini"
	sopsjson "github.com/getsops/sops/v3/stores/json"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"

	"github.com/StudlySpud/mintmark/internal/recipient"
)

// Formats a SOPS file can have, as sops names them.
const (
	FormatDotenv = "dotenv"
	FormatYAML   = "yaml"
	FormatJSON   = "json"
	FormatINI    = "ini"
	FormatBinary = "binary"
)

// FormatFor returns the format a file's name says, as sops decides it from the extension
// (.yaml/.yml, .json, .ini, .env), except that a name ending .env.sops (Mintmark's dotenv
// convention, F3) is dotenv too. Anything else is binary.
func FormatFor(p string) string {
	base := path.Base(p)
	switch {
	case strings.HasSuffix(base, ".env.sops") || strings.HasSuffix(base, ".env"):
		return FormatDotenv
	case strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml"):
		return FormatYAML
	case strings.HasSuffix(base, ".json"):
		return FormatJSON
	case strings.HasSuffix(base, ".ini"):
		return FormatINI
	}
	return FormatBinary
}

// Meta is what Metadata reads from a SOPS file that is not dotenv (research R8).
type Meta struct {
	Path         string
	Format       string
	RecipientSet []string // the age recipients, sorted
	ContentHash  string   // lowercase hex SHA-256 of the whole file (F72)
}

// Metadata reads the SOPS metadata of a YAML, JSON, INI or binary SOPS file with SOPS's own
// store for its format, without decrypting anything, and returns its age recipients and the
// whole file's hash. As for dotenv files, any other key type, key groups, Shamir settings and
// partial-encryption settings are refused, and so is a file whose content is not the format its
// name says. Errors name the file and the rule, never a value.
func Metadata(p string, data []byte) (*Meta, error) {
	fail := func(format string, a ...any) error {
		return &Error{Check: CheckParse, Path: p, Msg: fmt.Sprintf(format, a...)}
	}
	if len(data) > MaxFileSize {
		return nil, fail("file is larger than 1 MiB")
	}
	format := FormatFor(p)
	if format == FormatDotenv || Detect(data) != Other || !looksLike(format, data) {
		return nil, fail("content is not a SOPS %s file, the format its name says", format)
	}
	tree, err := loadTree(format, data)
	if err != nil {
		// SOPS's messages can quote the file; say only that it did not load.
		return nil, fail("content is not a SOPS %s file, the format its name says (sops could not load its metadata)", format)
	}
	md := tree.Metadata
	switch {
	case md.EncryptedSuffix != "" || md.UnencryptedRegex != "" || md.EncryptedRegex != "" ||
		md.UnencryptedCommentRegex != "" || md.EncryptedCommentRegex != "":
		return nil, fail("partial encryption is not allowed: every value must be encrypted")
	case md.UnencryptedSuffix != "" && md.UnencryptedSuffix != "_unencrypted":
		return nil, fail("unencrypted_suffix is not _unencrypted")
	case md.MACOnlyEncrypted:
		return nil, fail("mac_only_encrypted is not allowed: the MAC must cover every value")
	case md.ShamirThreshold > 1 || len(md.KeyGroups) != 1:
		return nil, fail("key groups are not supported")
	}
	m := &Meta{Path: p, Format: format}
	seen := map[string]bool{}
	for _, k := range md.KeyGroups[0] {
		ak, ok := k.(*sopsage.MasterKey)
		if !ok {
			return nil, fail("%s keys are not supported: only age recipients", k.TypeToIdentifier())
		}
		if _, err := recipient.Parse(ak.Recipient); err != nil {
			return nil, fail("an age recipient is not valid: %v", err)
		}
		if seen[ak.Recipient] {
			return nil, fail("an age recipient appears twice")
		}
		seen[ak.Recipient] = true
		m.RecipientSet = append(m.RecipientSet, ak.Recipient)
	}
	switch {
	case len(m.RecipientSet) == 0:
		return nil, fail("no age recipients")
	case len(m.RecipientSet) > MaxRecipients:
		return nil, fail("more than %d recipients", MaxRecipients)
	}
	sort.Strings(m.RecipientSet)
	sum := sha256.Sum256(data)
	m.ContentHash = hex.EncodeToString(sum[:])
	return m, nil
}

// looksLike is a check of the content's shape against the format the name says, before SOPS's
// store reads it: YAML parsers also read JSON, so a JSON file named .yaml would otherwise load.
func looksLike(format string, data []byte) bool {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	isJSON := bytes.HasPrefix(trimmed, []byte("{"))
	switch format {
	case FormatYAML:
		return !isJSON && bytes.Contains(data, []byte("\nsops:\n"))
	case FormatJSON, FormatBinary:
		return isJSON
	case FormatINI:
		return !isJSON && bytes.Contains(data, []byte("\n[sops]\n"))
	}
	return false
}

// loadTree loads a SOPS file that is not dotenv with SOPS's own store for its format, without
// decrypting anything.
func loadTree(format string, data []byte) (sops.Tree, error) {
	switch format {
	case FormatYAML:
		return sopsyaml.NewStore(&config.YAMLStoreConfig{}).LoadEncryptedFile(data)
	case FormatJSON:
		return sopsjson.NewStore(&config.JSONStoreConfig{}).LoadEncryptedFile(data)
	case FormatINI:
		return sopsini.NewStore(&config.INIStoreConfig{}).LoadEncryptedFile(data)
	}
	return sopsjson.NewBinaryStore(&config.JSONBinaryStoreConfig{}).LoadEncryptedFile(data)
}

// SameExceptRecipients reports whether two SOPS files that are not dotenv are the same in every
// part but their age recipients, compared through SOPS's store (research R10): the same data
// and encrypted values, the same MAC and the same other metadata. It is what lets a re-key that
// was interrupted before its re-seal be finished without trusting the file blindly.
func SameExceptRecipients(p string, a, b []byte) bool {
	format := FormatFor(p)
	if format == FormatDotenv {
		return false
	}
	if _, err := Metadata(p, a); err != nil {
		return false
	}
	if _, err := Metadata(p, b); err != nil {
		return false
	}
	ta, err := loadTree(format, a)
	if err != nil {
		return false
	}
	tb, err := loadTree(format, b)
	if err != nil {
		return false
	}
	if !reflect.DeepEqual(ta.Branches, tb.Branches) {
		return false
	}
	ma, mb := ta.Metadata, tb.Metadata
	ma.KeyGroups, mb.KeyGroups = nil, nil
	return reflect.DeepEqual(ma, mb)
}
