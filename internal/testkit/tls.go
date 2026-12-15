package testkit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestCA is a throwaway certificate authority for tests of native TLS (milestone 5, research
// R1). Its key lives only in memory and in the test's temporary directory; nothing is committed.
type TestCA struct {
	CertFile string // the CA certificate, PEM, for a client's trust
	Pool     *x509.CertPool

	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// TLSOptions shapes a leaf certificate issued by a TestCA. The zero value is a valid leaf for
// 127.0.0.1, ::1 and localhost, valid from an hour ago for 90 days, key file mode 0600.
type TLSOptions struct {
	NotAfter      time.Time   // zero: 90 days from now
	NotBefore     time.Time   // zero: an hour ago (or an hour before NotAfter, if that is earlier)
	DNSNames      []string    // zero: localhost
	KeyMode       os.FileMode // zero: 0600
	MismatchedKey bool        // write a key that does not match the certificate
	NoKey         bool        // write the certificate only
	NoIPs         bool        // no IP addresses in the certificate: names only
	// Atomic writes each file under a temporary name and renames it into place, as renewal
	// tools that swap files do; without it the files are rewritten in place, keeping their inode.
	Atomic bool
}

// TLSPair holds the files of an issued leaf.
type TLSPair struct {
	CertFile string
	KeyFile  string
	SHA256   string // hex SHA-256 of the leaf's DER, as the minter's summary reports it
	NotAfter time.Time
}

// NewTestCA makes a CA whose certificate is written under a temporary directory.
func NewTestCA(t testing.TB) *TestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(t),
		Subject:               pkix.Name{CommonName: "mintmark test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "ca.crt")
	writePEM(t, p, "CERTIFICATE", der, 0o644, false)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &TestCA{CertFile: p, Pool: pool, cert: cert, key: key}
}

// Issue writes a leaf certificate and key to dir/server.crt and dir/server.key, replacing any
// there, the way a renewal tool rewrites its files. Calling it again on the same dir is a
// renewal.
func (ca *TestCA) Issue(t testing.TB, dir string, o TLSOptions) TLSPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := o.NotAfter
	if notAfter.IsZero() {
		notAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	names := o.DNSNames
	if names == nil {
		names = []string{"localhost"}
	}
	notBefore := o.NotBefore
	if notBefore.IsZero() {
		notBefore = time.Now().Add(-time.Hour)
		if !notAfter.After(notBefore) {
			notBefore = notAfter.Add(-time.Hour)
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(t),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if !o.NoIPs {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	pair := TLSPair{CertFile: filepath.Join(dir, "server.crt"), KeyFile: filepath.Join(dir, "server.key"), NotAfter: notAfter}
	sum := sha256.Sum256(der)
	pair.SHA256 = hex.EncodeToString(sum[:])
	writePEM(t, pair.CertFile, "CERTIFICATE", der, 0o644, o.Atomic)
	if o.NoKey {
		return pair
	}
	if o.MismatchedKey {
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	mode := o.KeyMode
	if mode == 0 {
		mode = 0o600
	}
	writePEM(t, pair.KeyFile, "PRIVATE KEY", kder, mode, o.Atomic)
	return pair
}

// IssueTLSPair is NewTestCA(t).Issue(t, t.TempDir(), o), with the CA, for a test that needs
// one certificate.
func IssueTLSPair(t testing.TB, o TLSOptions) (*TestCA, TLSPair) {
	t.Helper()
	ca := NewTestCA(t)
	return ca, ca.Issue(t, t.TempDir(), o)
}

func serial(t testing.TB) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// writePEM writes one PEM block to p, then sets mode: in place (truncating), so a renewal keeps
// the file's inode as some renewal tools do, or, when atomic, to a temporary file renamed over p.
func writePEM(t testing.TB, p, typ string, der []byte, mode os.FileMode, atomic bool) {
	t.Helper()
	dst := p
	if atomic {
		dst = p + ".new"
		os.Remove(dst)
	}
	if err := os.WriteFile(dst, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dst, mode); err != nil {
		t.Fatal(err)
	}
	if atomic {
		if err := os.Rename(dst, p); err != nil {
			t.Fatal(err)
		}
	}
}
