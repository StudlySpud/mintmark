package serve

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
)

// HealthcheckTimeout is mintmark healthcheck's default limit on the whole check (N15).
const HealthcheckTimeout = 5 * time.Second

// Healthcheck is mintmark healthcheck's client (research R8): it reads the configuration, asks
// /readyz on the minter's own listen port through the loopback interface, and reports whether
// the minter is ready, in one line: "ready", "not ready: …" when /readyz answers other than 200,
// or "unreachable: …" when no answer was had (contract mintmark-config-changes.md). Warnings do
// not change the answer. It lives here because
// net/http is confined to this package (internal/archtest).
func Healthcheck(ctx context.Context, configPath string, timeout time.Duration) (ready bool, line string) {
	cfg, err := readConfig(configPath)
	if err != nil {
		return false, fmt.Sprintf("unreachable: %v", err)
	}
	addr, err := loopbackAddr(cfg.Listen)
	if err != nil {
		return false, fmt.Sprintf("unreachable: %v", err)
	}
	// No proxy from the environment, no keep-alive: one request to the local minter.
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	scheme := "http://"
	if cfg.TLS != nil {
		leaf, err := servingLeaf(cfg.TLS.CertFile)
		if err != nil {
			return false, fmt.Sprintf("unreachable: %v", err)
		}
		tr.TLSClientConfig = pinnedTo(leaf)
		scheme = "https://"
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+addr+"/readyz", nil)
	if err != nil {
		return false, "unreachable: cannot make the request"
	}
	client := &http.Client{Transport: tr}
	resp, err := client.Do(req)
	if exp := (expiredError{}); errors.As(err, &exp) {
		return false, "unreachable: " + exp.Error()
	}
	if errors.Is(err, errOtherCert) {
		// Unhealthy on purpose: a renewal the minter refused shows here, where the operator
		// looks, rather than only at expiry (final review J1, operator 2026-12-15).
		return false, fmt.Sprintf("unreachable: %v: the minter refused the new certificate files or has not loaded them yet; "+
			"see tls_reload_refused or config_reload in its log (a renewal not yet loaded clears within 30 s)", errOtherCert)
	}
	if err != nil {
		return false, fmt.Sprintf("unreachable: %s did not answer within %s or refused the connection", addr, timeout)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if failing := failingChecks(body); len(failing) > 0 {
			return false, "not ready: " + strings.Join(failing, ", ") + " (the minter's log says why)"
		}
		return false, fmt.Sprintf("not ready: /readyz answered %d; the minter's log says why", resp.StatusCode)
	}
	return true, "ready"
}

// failingChecks names, sorted, the checks a /readyz body reports as failing; none when the body
// is not one. Only the fixed check names are printed, never other text from the body.
func failingChecks(body []byte) []string {
	var r struct {
		Checks map[string]string `json:"checks"`
	}
	if json.Unmarshal(body, &r) != nil {
		return nil
	}
	var out []string
	for k, v := range r.Checks {
		if v == checkFailing && validCheck[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

var validCheck = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range checkNames {
		m[n] = true
	}
	return m
}()

// servingLeaf reads the configured certificate file (public; the key is never read) and returns
// its first certificate's DER, the leaf the minter serves.
func servingLeaf(certFile string) ([]byte, error) {
	data, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("cannot read the TLS certificate %s", certFile)
	}
	for {
		var b *pem.Block
		if b, data = pem.Decode(data); b == nil {
			return nil, fmt.Errorf("the TLS certificate %s has no PEM certificate in it", certFile)
		}
		if b.Type == "CERTIFICATE" {
			return b.Bytes, nil
		}
	}
}

var errOtherCert = errors.New("the minter serves a certificate other than the configured cert_file")

// expiredError: the minter serves the configured certificate, but it has expired.
type expiredError struct{ at time.Time }

func (e expiredError) Error() string {
	return "the minter's certificate expired at " + e.at.UTC().Format(time.RFC3339) + ", so clients refuse it: renew it"
}

// pinnedTo trusts exactly one certificate, whatever names it carries and whoever issued it: the
// one the configuration says the minter serves, so a certificate for mint.example.com passes on
// loopback, and nothing else does (research R8); and not once it has expired. Right after a renewal, until the minter's next
// check picks the new files up (at most 30 s), the two differ and the check fails; the image's
// HEALTHCHECK retries before Docker marks the container unhealthy.
func pinnedTo(leaf []byte) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // replaced by the exact comparison below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, leaf) {
				return errOtherCert
			}
			// The bytes are trusted, but not past their date: every real client refuses an
			// expired certificate, so the minter is no use to them (phase 7 review M1).
			if c := cs.PeerCertificates[0]; time.Now().After(c.NotAfter) {
				return expiredError{c.NotAfter}
			}
			return nil
		},
	}
}

// loopbackAddr is where the healthcheck asks: a specific IP address in listen is used as it is,
// since a minter bound only to it does not answer anywhere else (Linux carries a connection to
// the machine's own address over the loopback interface anyway); a wildcard (empty, 0.0.0.0, ::)
// or a hostname becomes loopback, ::1 for ::, else 127.0.0.1 (phase 6 review L1).
func loopbackAddr(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("listen %q is not host:port", listen)
	}
	a, err := netip.ParseAddr(host)
	switch {
	case err != nil: // empty or a hostname
		return net.JoinHostPort("127.0.0.1", port), nil
	case a.IsUnspecified() && a.Is6() && !a.Is4In6():
		return net.JoinHostPort("::1", port), nil
	case a.IsUnspecified():
		return net.JoinHostPort("127.0.0.1", port), nil
	}
	return net.JoinHostPort(a.String(), port), nil
}
