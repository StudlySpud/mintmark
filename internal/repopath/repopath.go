// Package repopath is the one rule for a repository path that a Mintmark file records (the host
// ledger, an approval), so that what one part writes, every other can read back.
package repopath

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxLen bounds a path, in bytes.
const MaxLen = 4096

// Check reports why p is not a clean repository path: 1 to MaxLen bytes of valid UTF-8 with no
// control character, relative, its segments separated by "/" and none empty, "." or "..". Its
// errors complete "the path ..." and never hold p itself.
func Check(p string) error {
	switch {
	case p == "":
		return errors.New("is empty")
	case len(p) > MaxLen:
		return fmt.Errorf("is longer than %d bytes", MaxLen)
	case !utf8.ValidString(p):
		return errors.New("is not valid UTF-8")
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return fmt.Errorf("contains the control character U+%04X", r)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("has an empty, '.' or '..' segment (or a leading or trailing '/')")
		}
	}
	return nil
}

// shellSafe are the characters no shell gives a meaning to.
const shellSafe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-"

// ShellQuote is v as one word of a shell command Mintmark suggests: as it is when plain, in single
// quotes otherwise.
func ShellQuote(v string) string {
	if v != "" && strings.Trim(v, shellSafe) == "" {
		return v
	}
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}
