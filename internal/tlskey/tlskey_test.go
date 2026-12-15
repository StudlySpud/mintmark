package tlskey_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tlskey"
)

// refused loads the pair and returns the error, failing the test if it loaded.
func refused(t *testing.T, p testkit.TLSPair) string {
	t.Helper()
	pair, err := tlskey.Load(p.CertFile, p.KeyFile, time.Now())
	if err == nil {
		t.Fatalf("loaded: %+v", pair.Summary)
	}
	noKeyIn(t, p, err.Error())
	return err.Error()
}

// noKeyIn fails if s quotes anything of the key file.
func noKeyIn(t *testing.T, p testkit.TLSPair, s string) {
	t.Helper()
	key, err := os.ReadFile(p.KeyFile)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(key), "\n") {
		if len(line) > 8 && !strings.HasPrefix(line, "-----") && strings.Contains(s, line) {
			t.Fatalf("%q quotes the key file", s)
		}
	}
	if strings.Contains(s, "PRIVATE KEY-----") {
		t.Fatalf("%q quotes a PEM key", s)
	}
}

// TestTLSKey_FR002_GroupReadableRefusedUnopened: a key file with any group or other bit is
// refused, naming the file and its mode, and is never opened (6.3).
func TestTLSKey_FR002_GroupReadableRefusedUnopened(t *testing.T) {
	ca := testkit.NewTestCA(t)
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o602, 0o610} {
		p := ca.Issue(t, t.TempDir(), testkit.TLSOptions{KeyMode: mode})
		opens := testkit.WatchOpens(t, p.KeyFile)
		_, err := tlskey.Load(p.CertFile, p.KeyFile, time.Now())
		n := opens() // before the test itself reads the key to check the message
		if err == nil {
			t.Fatalf("mode %04o loaded", mode)
		}
		msg := err.Error()
		noKeyIn(t, p, msg)
		if want := fmt.Sprintf("mode %04o", mode); !strings.Contains(msg, want) || !strings.Contains(msg, p.KeyFile) {
			t.Errorf("mode %04o: %q does not name the file and %s", mode, msg, want)
		}
		if n != 0 {
			t.Errorf("mode %04o: the key file was opened %d times", mode, n)
		}
	}
	// A directory where the key should be is refused without being read either.
	p := ca.Issue(t, t.TempDir(), testkit.TLSOptions{NoKey: true})
	if err := os.Mkdir(p.KeyFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if msg := refused(t, p); !strings.Contains(msg, "not a regular file") {
		t.Errorf("a directory: %q", msg)
	}
}

// TestTLSKey_FR003_Mismatched: a key that is not the certificate's is refused.
func TestTLSKey_FR003_Mismatched(t *testing.T) {
	_, p := testkit.IssueTLSPair(t, testkit.TLSOptions{MismatchedKey: true})
	if msg := refused(t, p); !strings.Contains(msg, "does not match") || !strings.Contains(msg, p.KeyFile) {
		t.Errorf("%q", msg)
	}
}

// TestTLSKey_FR003_Expired: a certificate past its expiry is refused, naming when it expired.
func TestTLSKey_FR003_Expired(t *testing.T) {
	_, p := testkit.IssueTLSPair(t, testkit.TLSOptions{NotAfter: time.Now().Add(-time.Minute)})
	if msg := refused(t, p); !strings.Contains(msg, "expired at") || !strings.Contains(msg, p.CertFile) {
		t.Errorf("%q", msg)
	}
	// The same pair loads at a time before its expiry: the check uses the time given.
	if _, err := tlskey.Load(p.CertFile, p.KeyFile, p.NotAfter.Add(-30*time.Second)); err != nil {
		t.Errorf("before expiry: %v", err)
	}
}

// TestTLSKey_FR003_NotYetValid: a certificate whose validity starts later is refused, naming
// when it starts (phase 7 review L1).
func TestTLSKey_FR003_NotYetValid(t *testing.T) {
	_, p := testkit.IssueTLSPair(t, testkit.TLSOptions{NotBefore: time.Now().Add(48 * time.Hour)})
	if msg := refused(t, p); !strings.Contains(msg, "is not valid until") || !strings.Contains(msg, p.CertFile) {
		t.Errorf("%q", msg)
	}
	if _, err := tlskey.Load(p.CertFile, p.KeyFile, time.Now().Add(72*time.Hour)); err != nil {
		t.Errorf("once valid: %v", err)
	}
}

// TestTLSKey_FR002_ChangedWhileLoading: a key file replaced or made group-readable between the
// mode check and the load is not served: the load is discarded with ErrChanged (phase 7 review
// L2), and the same files load once they are left alone.
func TestTLSKey_FR002_ChangedWhileLoading(t *testing.T) {
	ca := testkit.NewTestCA(t)
	dir := t.TempDir()
	p := ca.Issue(t, dir, testkit.TLSOptions{})
	for name, change := range map[string]func(){
		"chmod":    func() { os.Chmod(p.KeyFile, 0o644) },
		"replaced": func() { ca.Issue(t, dir, testkit.TLSOptions{Atomic: true}) },
	} {
		t.Run(name, func(t *testing.T) {
			defer tlskey.SetAfterLoad(change)()
			_, err := tlskey.Load(p.CertFile, p.KeyFile, time.Now())
			if !errors.Is(err, tlskey.ErrChanged) {
				t.Fatalf("got %v, want ErrChanged", err)
			}
			os.Chmod(p.KeyFile, 0o600)
		})
	}
	if _, err := tlskey.Load(p.CertFile, p.KeyFile, time.Now()); err != nil {
		t.Errorf("left alone: %v", err)
	}
}

// TestTLSKey_FR003_Unparsable: files that are not PEM, a missing key and a missing certificate
// are refused with a fixed cause naming the file, quoting nothing from it.
func TestTLSKey_FR003_Unparsable(t *testing.T) {
	ca := testkit.NewTestCA(t)
	junk := []byte("-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5IGF0IGFsbCBqdXN0IHRleHQ=\n-----END PRIVATE KEY-----\n")
	for name, c := range map[string]struct {
		change func(p testkit.TLSPair)
		want   string
	}{
		"key junk":     {func(p testkit.TLSPair) { write(t, p.KeyFile, junk) }, "is not a PEM private key"},
		"key empty":    {func(p testkit.TLSPair) { write(t, p.KeyFile, nil) }, "is not a PEM private key"},
		"key is cert":  {func(p testkit.TLSPair) { write(t, p.KeyFile, read(t, p.CertFile)) }, "is not a PEM private key"},
		"cert junk":    {func(p testkit.TLSPair) { write(t, p.CertFile, []byte("hello\n")) }, "is not a PEM certificate"},
		"cert is key":  {func(p testkit.TLSPair) { write(t, p.CertFile, read(t, p.KeyFile)) }, "is not a PEM certificate"},
		"key missing":  {func(p testkit.TLSPair) { os.Remove(p.KeyFile) }, "does not exist"},
		"cert missing": {func(p testkit.TLSPair) { os.Remove(p.CertFile) }, "does not exist"},
	} {
		t.Run(name, func(t *testing.T) {
			p := ca.Issue(t, t.TempDir(), testkit.TLSOptions{})
			c.change(p)
			if msg := refused(t, p); !strings.Contains(msg, c.want) {
				t.Errorf("%q, want %q", msg, c.want)
			}
		})
	}
}

// TestTLSKey_Summary: a loaded pair's summary is the certificate's subject, the SHA-256 of the
// leaf's DER and its expiry, and nothing from the key.
func TestTLSKey_Summary(t *testing.T) {
	_, p := testkit.IssueTLSPair(t, testkit.TLSOptions{DNSNames: []string{"mint.example.com"}})
	pair, err := tlskey.Load(p.CertFile, p.KeyFile, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := pair.Summary
	if s.Subject != "CN=mint.example.com" || s.SHA256 != p.SHA256 || s.NotAfter.Unix() != p.NotAfter.Unix() || s.NotAfter.Location() != time.UTC {
		t.Errorf("summary %+v, want CN=mint.example.com %s %s", s, p.SHA256, p.NotAfter)
	}
	noKeyIn(t, p, fmt.Sprintf("%+v %#v", s, s))
	if c := pair.Certificate(); c == nil || len(c.Certificate) == 0 {
		t.Error("no certificate for the TLS stack")
	}
}

// TestTLSKey_Stamp: the stamp is the same while nothing changes, and differs after a renewal
// rewritten in place or swapped in by rename, without reading either file.
func TestTLSKey_Stamp(t *testing.T) {
	ca := testkit.NewTestCA(t)
	dir := t.TempDir()
	p := ca.Issue(t, dir, testkit.TLSOptions{})
	pair, err := tlskey.Load(p.CertFile, p.KeyFile, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	same := func() bool {
		t.Helper()
		s, err := tlskey.StampOf(p.CertFile, p.KeyFile)
		if err != nil {
			t.Fatal(err)
		}
		return s == pair.Stamp
	}
	if !same() {
		t.Fatal("the stamp changed with nothing written")
	}
	opens := testkit.WatchOpens(t, p.KeyFile)
	same()
	if n := opens(); n != 0 {
		t.Errorf("stamping opened the key %d times", n)
	}
	ca.Issue(t, dir, testkit.TLSOptions{})
	if same() {
		t.Error("a renewal rewritten in place kept the stamp")
	}
	if pair, err = tlskey.Load(p.CertFile, p.KeyFile, time.Now()); err != nil {
		t.Fatal(err)
	}
	ca.Issue(t, dir, testkit.TLSOptions{Atomic: true})
	if same() {
		t.Error("a renewal renamed into place kept the stamp")
	}
	if _, err := tlskey.StampOf(filepath.Join(dir, "nope"), p.KeyFile); err == nil {
		t.Error("a missing file stamped")
	}
}

func write(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
