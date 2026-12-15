package serve

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
)

// errForwardedFor and errForwardedProto are the two refusals of a trusted proxy's headers; their
// text is the response's fixed detail (contract mint-api-changes.md).
var (
	errForwardedFor   = errors.New("X-Forwarded-For is not a list of IP addresses")
	errForwardedProto = errors.New("X-Forwarded-Proto is not http or https")
)

// client is where a request came from (data-model.md Client address): the peer of the
// connection, and the client, which is the peer unless the peer is a trusted proxy that named
// another address. scheme is X-Forwarded-Proto from a trusted proxy, or "".
type client struct {
	peer   netip.Addr
	addr   netip.Addr
	scheme string
}

// String is the client's address for logs, or "" when the connection's address could not be read.
func (c client) String() string {
	if !c.addr.IsValid() {
		return ""
	}
	return c.addr.String()
}

// peerAddr is the connection's remote address, unmapped and without a zone; invalid when
// RemoteAddr is not an address and port.
func peerAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap().WithZone("")
}

// trustedBy reports whether a is inside one of the prefixes. The config stores IPv4-mapped
// ranges as IPv4 (FR-026), and a is unmapped, so the two compare alike.
func trustedBy(a netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientOf works out the client of research R7. From a peer outside trusted, forwarded headers
// are ignored. From a trusted proxy, every X-Forwarded-For header is joined in order, split on
// commas and each element parsed strictly as a bare address (no port, brackets, zone or
// "unknown"); walking from the right, the first address not itself trusted is the client, or the
// leftmost when all are. Any malformed element, or an X-Forwarded-Proto other than http or https,
// is an error: the request is refused, never repaired (N3). On error the returned client is the
// peer, for recording the refusal.
func clientOf(r *http.Request, trusted []netip.Prefix) (client, error) {
	c := client{peer: peerAddr(r)}
	c.addr = c.peer
	if !c.peer.IsValid() || !trustedBy(c.peer, trusted) {
		return c, nil
	}
	if protos := r.Header.Values("X-Forwarded-Proto"); len(protos) > 0 {
		for _, p := range splitList(protos) {
			if p != "http" && p != "https" {
				return c, errForwardedProto
			}
			c.scheme = p // the rightmost, set by the proxy nearest the minter
		}
	}
	fwd := r.Header.Values("X-Forwarded-For")
	if len(fwd) == 0 {
		return c, nil
	}
	elems := splitList(fwd)
	addrs := make([]netip.Addr, 0, len(elems))
	for _, e := range elems {
		a, err := netip.ParseAddr(e)
		if err != nil || a.Zone() != "" {
			return c, errForwardedFor
		}
		addrs = append(addrs, a.Unmap())
	}
	for i := len(addrs) - 1; i >= 0; i-- {
		if !trustedBy(addrs[i], trusted) {
			c.addr = addrs[i]
			return c, nil
		}
	}
	c.addr = addrs[0]
	return c, nil
}

// splitList joins header values with commas and splits them again, trimming spaces and tabs
// only from each element. An empty element stays, so the caller refuses it.
func splitList(values []string) []string {
	parts := strings.Split(strings.Join(values, ","), ",")
	for i, p := range parts {
		parts[i] = strings.Trim(p, " \t")
	}
	return parts
}
