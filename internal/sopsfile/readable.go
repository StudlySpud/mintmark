package sopsfile

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/getsops/sops/v3"
)

// Readable is what anyone can read, without a key, in a SOPS file that is not dotenv. Entries are
// key paths such as smtp.note_unencrypted or users[0].name: never a value or a comment's text.
type Readable struct {
	// Named are the parts SOPS leaves readable on purpose: each topmost key ending in the file's
	// unencrypted suffix that has something readable under it, and each comment that is not
	// encrypted, which sops only warns about.
	Named []string
	// Unexpected are values readable though no key on their path ends in the suffix. sops cannot
	// decrypt a file that holds one.
	Unexpected []string
}

// FindReadable lists what is readable in the YAML, JSON, INI or binary SOPS file data, without
// decrypting anything. Empty strings, nulls and empty lists and maps are not listed: SOPS leaves
// them as they are.
func FindReadable(p string, data []byte) (*Readable, error) {
	format := FormatFor(p)
	if format == FormatDotenv {
		return nil, errors.New("a dotenv file is parsed strictly instead")
	}
	tree, err := loadTree(format, data)
	if err != nil { // SOPS's messages can quote the file
		return nil, &Error{Check: CheckParse, Path: p, Msg: "sops could not load it"}
	}
	w := readableWalk{suffix: tree.Metadata.UnencryptedSuffix}
	for _, b := range tree.Branches {
		w.branch(b, "")
	}
	return &w.out, nil
}

type readableWalk struct {
	suffix string
	out    Readable
}

func (w *readableWalk) branch(b sops.TreeBranch, at string) {
	for _, item := range b {
		if c, ok := item.Key.(sops.Comment); ok {
			w.comment(c, at)
			continue
		}
		key := fmt.Sprint(item.Key)
		p := keyName(key)
		if at != "" {
			p = at + "." + p
		}
		if w.suffix != "" && strings.HasSuffix(key, w.suffix) {
			if anyReadable(item.Value) {
				w.out.Named = append(w.out.Named, p)
			}
			continue
		}
		w.value(item.Value, p)
	}
}

func (w *readableWalk) value(v any, at string) {
	switch v := v.(type) {
	case sops.TreeBranch:
		w.branch(v, at)
	case []any:
		for i, e := range v {
			w.value(e, fmt.Sprintf("%s[%d]", at, i))
		}
	case sops.Comment:
		w.comment(v, at)
	default:
		if readableLeaf(v) {
			w.out.Unexpected = append(w.out.Unexpected, at)
		}
	}
}

func (w *readableWalk) comment(c sops.Comment, at string) {
	if !readableLeaf(c.Value) {
		return
	}
	where := "a comment"
	if at != "" {
		where += " in " + at
	}
	w.out.Named = append(w.out.Named, where)
}

// anyReadable reports whether v holds a readable value or comment, at any depth.
func anyReadable(v any) bool {
	switch v := v.(type) {
	case sops.TreeBranch:
		for _, item := range v {
			if c, ok := item.Key.(sops.Comment); ok && readableLeaf(c.Value) || anyReadable(item.Value) {
				return true
			}
		}
		return false
	case []any:
		for _, e := range v {
			if anyReadable(e) {
				return true
			}
		}
		return false
	case sops.Comment:
		return readableLeaf(v.Value)
	}
	return readableLeaf(v)
}

// readableLeaf reports whether one value is there in plain text: anything but nothing, an empty
// string and an ENC[...] value.
func readableLeaf(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case string:
		return v != "" && !encrypted(v)
	case []byte:
		return len(v) > 0 && !encrypted(string(v))
	}
	return true
}

var anyEncValue = regexp.MustCompile(`^ENC\[AES256_GCM,data:([A-Za-z0-9+/]*={0,2}),iv:([A-Za-z0-9+/]+={0,2}),tag:([A-Za-z0-9+/]+={0,2}),type:(?:str|int|float|bool|time|bytes|comment)\]$`)

// encrypted reports whether v is exactly one ENC[...] value as SOPS writes it, of any type, with
// nothing before or after it that would be readable.
func encrypted(v string) bool {
	m := anyEncValue.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	sizes := []int{-1, 32, 16} // data of any length, a 32-byte IV and a 16-byte tag
	for i, want := range sizes {
		b, err := base64.StdEncoding.Strict().DecodeString(m[i+1])
		if err != nil || want >= 0 && len(b) != want {
			return false
		}
	}
	return true
}

var plainKey = regexp.MustCompile(`^[A-Za-z0-9_/-]{1,128}$`)

// keyName is a key as a message shows it: quoted, and cut, when it holds anything that could be
// mistaken for something else or act on a terminal.
func keyName(k string) string {
	if plainKey.MatchString(k) {
		return k
	}
	if r := []rune(k); len(r) > 128 {
		k = string(r[:128]) + "..."
	}
	return strconv.QuoteToASCII(k)
}
