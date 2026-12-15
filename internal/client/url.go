// Package client holds every outbound HTTP call Mintmark makes: the mint client, trust add and
// the status commands (milestone 6 research R1). Only this package and internal/serve may use
// net/http, and internal/serve never imports this one, so the minter makes no outbound call (N7).
package client

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// AllowHTTPEnv allows plain http:// to another machine for a whole environment, as
// --allow-http does for one call (F63). Its only accepted value is "1".
const AllowHTTPEnv = "MINTMARK_ALLOW_HTTP"

// Server is a checked minter address and how plain http:// to it was allowed, if it was.
type Server struct {
	*url.URL
	allowedBy string // "--allow-http" or "MINTMARK_ALLOW_HTTP=1"; "" when not needed
}

// ServerURL checks a minter's address (research R3): https always; http to this machine
// (localhost, 127.0.0.1, ::1) always; http to another machine only with --allow-http or
// MINTMARK_ALLOW_HTTP=1. Any other value of the variable is an error naming it, so a typo never
// silently means "off". The URL has a host and no user information, query or fragment; a path
// (a proxy's prefix) is kept, without a trailing slash.
func ServerURL(raw string, allowFlag bool, getenv func(string) string) (*Server, error) {
	allowedBy := ""
	switch v := getenv(AllowHTTPEnv); v {
	case "":
	case "1":
		allowedBy = AllowHTTPEnv + "=1"
	default:
		return nil, fmt.Errorf("%s must be unset or exactly 1, not %q", AllowHTTPEnv, printableOrNot(v))
	}
	if allowFlag {
		allowedBy = "--allow-http"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Opaque != "" {
		return nil, errors.New("--server must be a URL such as https://mint.example.com")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("--server must have no user name, query or fragment")
	}
	switch u.Scheme {
	case "https":
		allowedBy = ""
	case "http":
		if loopback(u.Hostname()) {
			allowedBy = ""
		} else if allowedBy == "" {
			return nil, errors.New("--server is plain http:// to a host that is not this machine: use https://, or --allow-http (or " + AllowHTTPEnv + "=1) if you mean it")
		}
	default:
		return nil, errors.New("--server must start with https:// (or http:// with --allow-http)")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawPath = ""
	return &Server{URL: u, allowedBy: allowedBy}, nil
}

// Warning is the one line printed on every call that goes to another machine over plain
// http:// (F63), or "" when there is nothing to warn of. doing says what the call does
// ("checking", "minting at"), and risk what plain http:// costs it.
func (s *Server) Warning(doing, risk string) string {
	if s.allowedBy == "" {
		return ""
	}
	return "warning: " + s.allowedBy + ": " + doing + " " + s.Host + " over plain http://, so " + risk
}

// Endpoint is the URL of path (such as "/v1/mint") on the server, after any prefix.
func (s *Server) Endpoint(path string) string {
	u := *s.URL
	u.Path += path
	return u.String()
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// printableOrNot returns s when it is short and printable, else a fixed stand-in, so an error
// never carries control characters or a long string from the environment.
func printableOrNot(s string) string {
	if len(s) > 16 {
		return "(a long value)"
	}
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			return "(an unprintable value)"
		}
	}
	return s
}
