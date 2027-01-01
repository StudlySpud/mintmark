// Package signers reads and writes operator signer files: the minter's data directory, a deploy
// host's /etc/mintmark/operator_signers and the repository's .mintmark/operator_signers, all in
// the allowed_signers subset package sshsig parses
// (docs/reference/operator-signers.md). Only public keys are ever
// accepted: input that looks like a private key is refused without being echoed.
package signers

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// DefaultPrincipal is the principal of an entry Mintmark writes unless told otherwise.
const DefaultPrincipal = "operator"

// Namespaces are the operator signature namespaces every written entry permits, so the
// entry can never vouch for a receipt (mintmark/v1).
var Namespaces = []string{"mintmark-policy/v1", "mintmark-sops/v1", "mintmark-seal/v1", "mintmark-accept/v1", "mintmark-delete/v1", "mintmark-seal-minted/v1"}

var principalRule = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

// Load reads and parses an operator signers file. A missing file is an error the caller can
// test with errors.Is(err, fs.ErrNotExist).
func Load(path string) ([]sshsig.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ss, err := sshsig.ParseOperatorSigners(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ss, nil
}

// AddResult says what Add did.
type AddResult struct {
	Added       bool   // false when the key was already present
	Fingerprint string // the key's, as ssh-keygen -l prints it
	KeyType     string
}

// ParsePublicKey checks keyLine is exactly one operator public key, "<type> <base64>
// [<comment>]", and returns it with its comment. The error never contains the input.
func ParsePublicKey(keyLine string) (ssh.PublicKey, string, error) {
	in := strings.TrimSuffix(keyLine, "\n")
	switch {
	case strings.Contains(in, "PRIVATE KEY") || strings.HasPrefix(strings.TrimSpace(in), "-----BEGIN"):
		return nil, "", errors.New("this looks like a private key: give the public key (the .pub file); nothing was written")
	case strings.Contains(in, "\n"):
		return nil, "", errors.New("give exactly one public key on one line")
	case strings.ContainsAny(in, "\r\x00"):
		return nil, "", errors.New("the key contains a carriage return or NUL")
	}
	fields := strings.Fields(in)
	if len(fields) < 2 {
		return nil, "", errors.New("not a public key line: expected <key type> <base64> [comment]")
	}
	if !slices.Contains(sshsig.OperatorKeyTypes, fields[0]) {
		if strings.HasPrefix(fields[0], "ssh-") || strings.HasPrefix(fields[0], "ecdsa-") || strings.HasPrefix(fields[0], "sk-") {
			return nil, "", fmt.Errorf("key type is not allowed for an operator key: use %s", strings.Join(sshsig.OperatorKeyTypes, ", "))
		}
		return nil, "", errors.New("not a public key line, or it starts with options: give only <key type> <base64> [comment]")
	}
	if err := sshsig.CheckSupported(fields[0]); err != nil {
		return nil, "", err
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(fields[1])
	if err != nil {
		return nil, "", errors.New("the key is not valid base64")
	}
	key, err := ssh.ParsePublicKey(raw)
	if err != nil || key.Type() != fields[0] {
		return nil, "", fmt.Errorf("the key is not a valid %s key", fields[0])
	}
	comment := ""
	if len(fields) > 2 {
		comment = strings.TrimSpace(in[strings.Index(in, fields[1])+len(fields[1]):])
	}
	return key, comment, nil
}

// NameFor returns the name Mintmark writes as sealed_by or accepted_by when signing with key
// (F85): the first principal of key's entry in signers. A key with no entry is refused, since
// its signature would not verify; so is an entry whose first principal is not a valid name.
func NameFor(signers []sshsig.Signer, key ssh.PublicKey) (string, error) {
	want := key.Marshal()
	for _, s := range signers {
		if !bytes.Equal(s.PublicKey.Marshal(), want) {
			continue
		}
		name := s.Principals[0]
		if !principalRule.MatchString(name) {
			return "", fmt.Errorf("the operator signers entry on line %d for key %s is named %q, which is not 1 to 63 lowercase letters, digits, '.' and '-': rename it there before signing", s.Line, sshsig.Fingerprint(key), name)
		}
		return name, nil
	}
	return "", fmt.Errorf("the operator signers have no entry for key %s: add it with mintmark trust add-operator, or sign with a key that has one", sshsig.Fingerprint(key))
}

// Entry returns the line Mintmark writes for key: principal, the operator namespaces, the key and
// its comment.
func Entry(principal string, key ssh.PublicKey, comment string) string {
	line := principal + ` namespaces="` + strings.Join(Namespaces, ",") + `" ` +
		key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
	if comment != "" {
		line += " " + comment
	}
	return line
}

// Add appends an entry for the public key in keyLine to the file at path, creating it (mode
// 0644) if needed. principal "" means DefaultPrincipal. A key already present, under any comment
// or principal, changes nothing. Every existing line is kept byte for byte; a file the parser
// rejects is never rewritten.
func Add(path, keyLine, principal string) (AddResult, error) {
	if principal == "" {
		principal = DefaultPrincipal
	}
	if !principalRule.MatchString(principal) {
		return AddResult{}, fmt.Errorf("name %q is not 1 to 63 lowercase letters, digits, '.' and '-', starting with a letter or digit", principal)
	}
	key, comment, err := ParsePublicKey(keyLine)
	if err != nil {
		return AddResult{}, err
	}
	res := AddResult{Fingerprint: sshsig.Fingerprint(key), KeyType: key.Type()}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return res, err
	}
	exists := err == nil
	ss, err := sshsig.ParseOperatorSigners(data)
	if err != nil {
		return res, fmt.Errorf("%s: %w; fix it by hand, nothing was written", path, err)
	}
	for _, s := range ss {
		if bytes.Equal(s.PublicKey.Marshal(), key.Marshal()) {
			return res, nil
		}
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	data = append(data, Entry(principal, key, comment)+"\n"...)
	if _, err := sshsig.ParseOperatorSigners(data); err != nil {
		return res, fmt.Errorf("the new entry does not parse (%v); nothing was written", err)
	}
	mode := fs.FileMode(0o644)
	if exists {
		if fi, err := os.Stat(path); err == nil {
			mode = fi.Mode().Perm()
		}
	}
	if err := WriteAtomic(path, data, mode); err != nil {
		return res, err
	}
	res.Added = true
	return res, nil
}

// Remove drops every entry for the key with fingerprint fp from the file at path, keeping every
// other line byte for byte. An unknown fingerprint is an error; removing the last key is not.
func Remove(path, fp string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	ss, err := sshsig.ParseOperatorSigners(data)
	if err != nil {
		return fmt.Errorf("%s: %w; fix it by hand, nothing was written", path, err)
	}
	drop := map[int]bool{}
	for _, s := range ss {
		if sshsig.Fingerprint(s.PublicKey) == fp {
			drop[s.Line] = true
		}
	}
	if len(drop) == 0 {
		return fmt.Errorf("%s: no key with fingerprint %s", path, fp)
	}
	lines := strings.SplitAfter(string(data), "\n")
	var out strings.Builder
	for i, l := range lines {
		if !drop[i+1] {
			out.WriteString(l)
		}
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	return WriteAtomic(path, []byte(out.String()), fi.Mode().Perm())
}

// Overlap returns the fingerprints of keys that are in both the minter's signers and the
// operator's, sorted: one key must never be trusted as both kinds (invariant 7).
func Overlap(minter, operator []sshsig.Signer) []string {
	in := map[string]bool{}
	for _, s := range minter {
		in[string(s.PublicKey.Marshal())] = true
	}
	var out []string
	for _, s := range operator {
		fp := sshsig.Fingerprint(s.PublicKey)
		if in[string(s.PublicKey.Marshal())] && !slices.Contains(out, fp) {
			out = append(out, fp)
		}
	}
	slices.Sort(out)
	return out
}

// ErrOwner is a file that cannot be replaced because the new one could not keep its owner and
// group, and might then be closed to someone who can read it now.
var ErrOwner = errors.New("cannot keep the file's owner and group (run as its owner, or as root)")

// WriteAtomic writes data to path through a temporary file in the same directory: written,
// synced, given mode and, when path exists, its owner and group (keepOwner says when the owner may
// change), renamed over path, and the directory synced. A symbolic link at path is refused rather
// than replaced by a regular file, which would leave its target stale. A failure leaves path as it
// was.
func WriteAtomic(path string, data []byte, mode fs.FileMode) error {
	f, err := replacement(path, mode)
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// CanWrite reports why WriteAtomic could not write path with mode, or nil. It makes the temporary
// file WriteAtomic would and removes it, leaving path alone, so a command can find out before it
// starts something it could not finish.
func CanWrite(path string, mode fs.FileMode) error {
	f, err := replacement(path, mode)
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(f.Name())
}

// KeptMode is the mode to rewrite the file at path with: its own, or def when there is none.
func KeptMode(path string, def fs.FileMode) fs.FileMode {
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
		return fi.Mode().Perm()
	}
	return def
}

// replacement creates the empty temporary file that will replace path, with its mode, owner and
// group already set. On an error none is left.
func replacement(path string, mode fs.FileMode) (*os.File, error) {
	old, err := os.Lstat(path)
	switch {
	case err == nil && old.Mode()&fs.ModeSymlink != 0:
		return nil, fmt.Errorf("%s is a symbolic link: give the path of the file it points to", path)
	case err == nil && !old.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", path)
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return nil, err
	case err != nil:
		old = nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return nil, err
	}
	if err = f.Chmod(mode); err == nil && old != nil {
		if err = keepOwner(f, old, mode); err != nil {
			err = fmt.Errorf("%s: %w; nothing was written", path, err)
		}
	}
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}
