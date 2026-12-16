// Package envsafe finds hand-written values that Docker Compose would not pass on unchanged.
//
// render writes each value into the .env exactly as sops prints it in dotenv form, and Compose
// reads that file as a template (both as the project's .env and through --env-file or env_file:):
// it replaces $NAME with another variable, strips quotes around a value, trims spaces at either
// end and cuts the value at a space before #. Two more are refused to be safe, though Compose
// leaves them alone: a tab before # (some readers treat it as a comment too), and \n (a typed
// backslash then n), which sops stores as a line break, so any reader but Compose sees one.
// A minted value never has any of these; a person-chosen password can, and
// the app would then get a different value with nothing pointing at why. So such values are
// refused, never repaired (invariant 5), naming the variable and the reason, never the value.
// Measured against compose-go's dotenv parser (final M6 review J1).
package envsafe

import (
	"bytes"
	"unicode"
	"unicode/utf8"
)

// Check returns why a value, as sops prints it in a dotenv line, would reach a container changed
// through Docker Compose, or "" when it is safe.
func Check(v []byte) string {
	switch {
	case bytes.IndexByte(v, '$') >= 0:
		return "it has a $, which Docker Compose reads as the start of another variable's name"
	case bytes.Contains(v, []byte(`\n`)):
		return "it has \\n, which sops stores as a line break"
	case len(v) > 0 && (v[0] == '\'' || v[0] == '"'):
		return "it starts with a quote, which Docker Compose removes (with the matching quote, and anything after it)"
	}
	if r, _ := utf8.DecodeRune(v); len(v) > 0 && unicode.IsSpace(r) {
		return "it starts with a space, which Docker Compose removes"
	}
	if r, _ := utf8.DecodeLastRune(v); len(v) > 0 && unicode.IsSpace(r) {
		return "it ends with a space, which Docker Compose removes"
	}
	prevSpace := false
	for _, r := range string(v) {
		if r == '#' && prevSpace {
			return "it has a space or tab before #, where Docker Compose may end the value as a comment"
		}
		prevSpace = unicode.IsSpace(r)
	}
	return ""
}

// Unsafe is a variable whose value Check refuses.
type Unsafe struct {
	Name   string
	Reason string
}

// Lines checks the NAME=value lines of decrypted dotenv text, skipping blank lines and comments,
// and returns the first unsafe value, or nil.
func Lines(text []byte) *Unsafe {
	for len(text) > 0 {
		l, rest, _ := bytes.Cut(text, []byte{'\n'})
		text = rest
		if len(l) == 0 || l[0] == '#' {
			continue
		}
		name, v, ok := bytes.Cut(l, []byte{'='})
		if !ok {
			continue
		}
		if why := Check(v); why != "" {
			return &Unsafe{Name: string(name), Reason: why}
		}
	}
	return nil
}
