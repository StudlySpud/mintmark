package client

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
)

// CAFileEnv names a PEM bundle of extra certificates to trust, as --ca-file does (research R2).
const CAFileEnv = "MINTMARK_CA_FILE"

// maxCAFile bounds the CA bundle read.
const maxCAFile = 1 << 20

// Options shapes an outbound client.
type Options struct {
	// Proxy takes the proxy from HTTPS_PROXY, HTTP_PROXY and NO_PROXY (F50). The mint client
	// and trust add set it; the status commands, run on the minter's own network, do not.
	Proxy bool
	// CAFile, when set, is a PEM bundle trusted beside the system's certificates.
	CAFile string
	// Timeout bounds the whole call; 0 means 30 seconds.
	Timeout time.Duration
}

// CAFileFrom is --ca-file when given, else MINTMARK_CA_FILE.
func CAFileFrom(flag string, getenv func(string) string) string {
	if flag != "" {
		return flag
	}
	return getenv(CAFileEnv)
}

// ErrRedirect is the answer to any redirect: one could take a call, and its token, to another
// server.
var ErrRedirect = errors.New("the minter answered with a redirect, which Mintmark never follows")

// CheckCAFile reports whether file is a readable PEM bundle holding a certificate, so a command
// can refuse a bad --ca-file as a usage error before it does anything (phase 1 review L1).
func CheckCAFile(file string) error {
	if file == "" {
		return nil
	}
	_, err := caPool(file)
	return err
}

// New makes an HTTP client: TLS verified against the system's certificates and the CA file,
// no redirects, no keep-alives, bounded in time.
func New(o Options) (*http.Client, error) {
	tr := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	if o.Proxy {
		tr.Proxy = http.ProxyFromEnvironment
	}
	if o.CAFile != "" {
		pool, err := caPool(o.CAFile)
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	timeout := o.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrRedirect },
	}, nil
}

// caPool is the system's certificates plus those in file. A file that cannot be read, or that
// holds no certificate, is an error naming the file and never quoting it.
func caPool(file string) (*x509.CertPool, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("cannot read the CA file %s", file)
	}
	defer f.Close()
	b, err := readBounded(f, maxCAFile)
	if err != nil {
		return nil, fmt.Errorf("cannot read the CA file %s, or it is larger than 1 MiB", file)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("the CA file %s holds no PEM certificate", file)
	}
	return pool, nil
}
