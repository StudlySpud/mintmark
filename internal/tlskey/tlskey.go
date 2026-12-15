// Package tlskey loads the minter's TLS certificate and key: the one named exception to
// invariant 2 (product spec N22). It is the only package that loads a TLS key, and only through
// Go's standard TLS library (internal/archtest enforces both). The key never leaves this package
// except inside the tls.Certificate value Go's TLS stack uses, and nothing here logs or returns
// anything derived from it: a Pair's Summary holds only the certificate's public details.
package tlskey

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"
)

// Summary is a certificate's public details, as the log and /readyz show them.
type Summary struct {
	Subject  string
	SHA256   string // hex SHA-256 of the leaf certificate's DER
	NotAfter time.Time
}

// Stamp identifies one version of the two files without reading them: device, inode, size and
// modification time of each. A renewal tool that rewrites or replaces a file changes at least
// the inode or the time, so a reload compares stamps and never reads the key to notice a change
// (research R1).
type Stamp struct{ cert, key fileStamp }

type fileStamp struct {
	dev, ino uint64
	size     int64
	mtime    int64 // nanoseconds
	mode     os.FileMode
}

// Pair is a loaded certificate and key, with their files' stamp from just before the load.
type Pair struct {
	CertFile, KeyFile string
	Summary           Summary
	Stamp             Stamp

	cert *tls.Certificate
}

// Certificate is the pair for Go's TLS stack (tls.Config.GetCertificate).
func (p *Pair) Certificate() *tls.Certificate { return p.cert }

// StampOf stamps the two files, following symbolic links as a renewal tool's live links are.
func StampOf(certFile, keyFile string) (Stamp, error) {
	c, err := stampFile(certFile)
	if err != nil {
		return Stamp{}, err
	}
	k, err := stampFile(keyFile)
	if err != nil {
		return Stamp{}, err
	}
	return Stamp{cert: c, key: k}, nil
}

func stampFile(p string) (fileStamp, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return fileStamp{}, cause(p, err)
	}
	return stampOf(p, fi)
}

func stampOf(p string, fi os.FileInfo) (fileStamp, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileStamp{}, fmt.Errorf("%s: cannot read its file details", p)
	}
	return fileStamp{dev: uint64(st.Dev), ino: st.Ino, size: fi.Size(), mtime: fi.ModTime().UnixNano(), mode: fi.Mode()}, nil
}

// Load loads the pair at certFile and keyFile, refusing (FR-002, FR-003):
//   - a key file that is not a regular file or whose mode has any group or other bit, checked
//     with stat before the file is opened, so a key others can read is never read;
//   - files that cannot be read, do not parse, or whose key does not match the certificate;
//   - a certificate that is not valid at now: not yet valid, or expired.
//
// The key file is stat'ed again after the load: if it is no longer the file whose mode was
// checked (replaced or chmod'ed mid-load, as by a renewal landing then), the load is discarded
// with ErrChanged, so a key the check did not pass is never served (FR-002).
//
// Errors name the file and the cause, never anything read from the key.
func Load(certFile, keyFile string, now time.Time) (*Pair, error) {
	keyStamp, err := checkKeyFile(keyFile)
	if err != nil {
		return nil, err
	}
	certStamp, err := stampFile(certFile)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, loadCause(certFile, keyFile, err)
	}
	afterLoad()
	if again, err := checkKeyFile(keyFile); err != nil || again != keyStamp {
		return nil, fmt.Errorf("the TLS key %s: %w", keyFile, ErrChanged)
	}
	leaf := cert.Leaf // Go fills it in
	if leaf == nil {
		return nil, fmt.Errorf("the TLS certificate %s has no certificate in it", certFile)
	}
	if now.Before(leaf.NotBefore) {
		return nil, fmt.Errorf("the TLS certificate %s is not valid until %s", certFile, leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("the TLS certificate %s expired at %s", certFile, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	stamp := Stamp{cert: certStamp, key: keyStamp}
	sum := sha256.Sum256(cert.Certificate[0])
	return &Pair{CertFile: certFile, KeyFile: keyFile, Stamp: stamp, cert: &cert, Summary: Summary{
		Subject:  leaf.Subject.String(),
		SHA256:   hex.EncodeToString(sum[:]),
		NotAfter: leaf.NotAfter.UTC(),
	}}, nil
}

// ErrChanged: the key file changed while it was being loaded. Not a refusal of the files: the
// caller looks again (the reload loop at its next check, startup a few times at once).
var ErrChanged = errors.New("changed while it was being loaded")

// afterLoad runs between the load and the second look at the key file. Tests set it to change
// the file there; it does nothing otherwise.
var afterLoad = func() {}

// checkKeyFile stats the key file without opening it and refuses it unless it is a regular file
// with no group or other bits. The stamp includes the mode, so a chmod changes it.
func checkKeyFile(keyFile string) (fileStamp, error) {
	fi, err := os.Stat(keyFile)
	if err != nil {
		return fileStamp{}, cause(keyFile, err)
	}
	if !fi.Mode().IsRegular() {
		return fileStamp{}, fmt.Errorf("the TLS key %s is not a regular file", keyFile)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fileStamp{}, fmt.Errorf("the TLS key %s can be read or changed by group or others (mode %04o): chmod 600 %s", keyFile, perm, keyFile)
	}
	return stampOf(keyFile, fi)
}

// cause describes a file that cannot be read by the kind of failure only.
func cause(p string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s does not exist", p)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("%s cannot be read by the minter's user (permission denied)", p)
	}
	return fmt.Errorf("%s cannot be read", p)
}

// loadCause turns tls.LoadX509KeyPair's error into a fixed cause. Its own text is not passed
// on: a fixed list says the same without any risk of quoting what the files hold (N2).
func loadCause(certFile, keyFile string, err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return cause(pe.Path, err)
	}
	switch msg := err.Error(); {
	case msg == "tls: private key does not match public key":
		return fmt.Errorf("the TLS key %s does not match the certificate %s", keyFile, certFile)
	case strings.Contains(msg, "in certificate input") || strings.HasPrefix(msg, "x509:"):
		return fmt.Errorf("the TLS certificate %s is not a PEM certificate Go can parse", certFile)
	case strings.Contains(msg, "in key input") || strings.Contains(msg, "private key"):
		return fmt.Errorf("the TLS key %s is not a PEM private key Go can parse", keyFile)
	}
	return fmt.Errorf("the TLS certificate %s and key %s do not load as a PEM certificate and its private key", certFile, keyFile)
}
