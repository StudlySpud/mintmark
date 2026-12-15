package serve

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// HealthcheckTimeout is mintmark healthcheck's default limit on the whole check (N15).
const HealthcheckTimeout = 5 * time.Second

// Healthcheck is mintmark healthcheck's client (research R8): it reads the configuration, asks
// /readyz on the minter's own listen port through the loopback interface, and reports whether
// the minter is ready, in one line. Warnings do not change the answer. It lives here because
// net/http is confined to this package (internal/archtest).
func Healthcheck(ctx context.Context, configPath string, timeout time.Duration) (ready bool, line string) {
	cfg, err := readConfig(configPath)
	if err != nil {
		return false, fmt.Sprintf("not ready: %v", err)
	}
	addr, err := loopbackAddr(cfg.Listen)
	if err != nil {
		return false, fmt.Sprintf("not ready: %v", err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/readyz", nil)
	if err != nil {
		return false, "not ready: cannot make the request"
	}
	// No proxy from the environment, no keep-alive: one request to the local minter.
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Sprintf("not ready: %s did not answer within %s or refused the connection", addr, timeout)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("not ready: /readyz answered %d; the minter's log says why", resp.StatusCode)
	}
	return true, "ready"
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
