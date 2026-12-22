// Package envsafe writes values into the .env so that Docker Compose passes them on unchanged, and
// finds the hand-written ones it cannot do that for.
//
// Compose reads the .env as a template (both as the project's .env and through --env-file or
// env_file:): it replaces $NAME with another variable, strips quotes around a value, trims spaces
// at either end and cuts the value at a space before #. Inside single quotes it takes a $
// literally, so render writes a value that holds one in single quotes (AppendLine): a password
// hash such as $argon2id$... always does. Every other value is written exactly as sops prints it.
//
// Refused with a $, because single quotes cannot carry them: a single quote, and a backslash at
// the end. Refused too, because their meaning is ambiguous: $$ and ${, which someone moving a
// plain .env into sops may have written for one $, or for another variable's value.
//
// Two more are refused to be safe, though Compose leaves them alone: a tab before # (some readers
// treat it as a comment too), and \n (a typed backslash then n), which sops stores as a line break,
// so any reader but Compose sees one. A minted value never has any of these; a person-chosen
// password can, and the app would then get a different value with nothing pointing at why. So such
// values are refused, never repaired (invariant 5), naming the variable and the reason, never the
// value.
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
	case bytes.Contains(v, []byte(`\n`)):
		return "it has \\n, which sops stores as a line break"
	case len(v) > 0 && (v[0] == '\'' || v[0] == '"'):
		return "it starts with a quote, which Docker Compose removes (with the matching quote, and anything after it); if the quotes are only there to protect a $, remove them: render adds its own"
	case bytes.Contains(v, []byte("$$")):
		return "it has $$, which a plain .env uses to mean one $; if you mean one, write one: render keeps it as it is"
	case bytes.Contains(v, []byte("${")):
		return "it has ${, which a plain .env uses to insert another variable's value; render never does that"
	case needsQuotes(v) && bytes.IndexByte(v, '\'') >= 0:
		return "it has both a $ and a single quote, which cannot be written so that Docker Compose keeps both"
	case needsQuotes(v) && v[len(v)-1] == '\\':
		return "it has a $ and ends with a backslash, which cannot be written so that Docker Compose keeps both"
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

// needsQuotes reports whether Compose passes v on unchanged only inside single quotes.
func needsQuotes(v []byte) bool { return bytes.IndexByte(v, '$') >= 0 }

// AppendLine appends a NAME=value line, as sops prints it, to env in the form Docker Compose reads
// back unchanged, with a line break. The value must be one Check accepts.
func AppendLine(env, line []byte) []byte {
	name, v, _ := bytes.Cut(line, []byte{'='})
	if !needsQuotes(v) {
		return append(append(env, line...), '\n')
	}
	env = append(append(env, name...), "='"...)
	return append(append(env, v...), "'\n"...)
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
