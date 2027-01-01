// Package config parses mintmark.yaml, the minter's operational configuration (product spec 6.1
// and 6.2), exactly as docs/reference/mintmark-config.md fixes it: as strictly as the policy
// (N3).
// The file is not signed (F38); nothing in it chooses recipients.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/yamlstrict"
)

// MaxSize bounds mintmark.yaml.
const MaxSize = 64 << 10

// Bounds from the contract.
const (
	MaxTrustedProxies = 64
	MaxLimit          = 1_000_000
	MaxPathLen        = 4096
)

// Log levels.
const (
	LevelDebug = "debug"
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

// Signing key types, as ssh-keygen -t names them (issue #64).
const (
	KeyTypeHybrid  = "mldsa44-ed25519" // ssh-mldsa44-ed25519: ML-DSA-44 and Ed25519, post-quantum
	KeyTypeEd25519 = "ed25519"
)

// Config is a parsed mintmark.yaml (data-model.md Operational configuration).
type Config struct {
	Name           string
	Repository     string // the repository whose signed policy this minter serves
	Listen         string // default ":8080"
	SigningKeyFile string // empty: generated in the data directory
	SigningKeyType string // what to generate: KeyTypeHybrid (default) or KeyTypeEd25519
	TrustedProxies []netip.Prefix
	TLS            *TLS // native TLS; nil: plain HTTP behind a reverse proxy
	Limits         Limits
	LogLevel       string
}

// TLS is the tls mapping (N22).
type TLS struct {
	CertFile string
	KeyFile  string
}

// Limits are the rate limits of N19 (docs/reference/mint-api.md, Limits).
type Limits struct {
	PerTokenPerMinute          int
	GlobalPerMinute            int
	AuthFailuresPerIPPerMinute int
}

// Error is a configuration that breaks the grammar, with its line (0 when not on one line).
type Error struct {
	Line int
	Msg  string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("mintmark.yaml line %d: %s", e.Line, e.Msg)
	}
	return "mintmark.yaml: " + e.Msg
}

func asError(err error) error {
	var e *yamlstrict.Error
	if errors.As(err, &e) {
		return &Error{Line: e.Line, Msg: e.Msg}
	}
	return err
}

func errAt(n *yaml.Node, format string, a ...any) error {
	return asError(yamlstrict.At(n, format, a...))
}

var (
	nameRule = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
	portRule = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
)

// Parse parses mintmark.yaml strictly: anything outside the contract fails, naming the key and
// line. Nothing is repaired.
func Parse(data []byte) (*Config, error) {
	root, err := yamlstrict.Root(data, MaxSize, "64 KiB")
	if err != nil {
		return nil, asError(err)
	}
	keys, keyNodes, vals, err := yamlstrict.Mapping(root, "the configuration")
	if err != nil {
		return nil, asError(err)
	}
	c := &Config{
		Listen:         ":8080",
		TrustedProxies: []netip.Prefix{},
		Limits:         Limits{PerTokenPerMinute: 30, GlobalPerMinute: 120, AuthFailuresPerIPPerMinute: 10},
		LogLevel:       LevelInfo,
		SigningKeyType: KeyTypeHybrid,
	}
	haveName, haveRepo := false, false
	var typeNode *yaml.Node
	for i, k := range keys {
		v := vals[i]
		switch k {
		case "name":
			haveName = true
			s, err := yamlstrict.Str(v, k)
			if err != nil || !nameRule.MatchString(s) {
				return nil, errAt(v, "name must be 1 to 63 of a-z, 0-9, '.' and '-', starting with a letter or digit")
			}
			c.Name = s
		case "repository":
			haveRepo = true
			s, err := yamlstrict.Str(v, k)
			if err != nil || !policy.ValidRepository(s) {
				return nil, errAt(v, "repository must name the repository whose policy this minter serves, as the policy names it, such as acme/app")
			}
			c.Repository = s
		case "listen":
			s, err := yamlstrict.Str(v, k)
			if err == nil {
				err = checkListen(s)
			}
			if err != nil {
				return nil, errAt(v, "listen must be host:port, with port 1 to 65535 and host empty, an IP address or localhost")
			}
			c.Listen = s
		case "signing_key_file":
			if c.SigningKeyFile, err = absPath(v, k); err != nil {
				return nil, err
			}
		case "signing_key_type":
			typeNode = v
			s, err := yamlstrict.Str(v, k)
			if err != nil || (s != KeyTypeHybrid && s != KeyTypeEd25519) {
				return nil, errAt(v, "signing_key_type must be %s (the default) or %s", KeyTypeHybrid, KeyTypeEd25519)
			}
			c.SigningKeyType = s
		case "trusted_proxies":
			if c.TrustedProxies, err = proxies(v); err != nil {
				return nil, err
			}
		case "tls":
			if c.TLS, err = parseTLS(v); err != nil {
				return nil, err
			}
		case "limits":
			if err := parseLimits(v, &c.Limits); err != nil {
				return nil, err
			}
		case "log":
			if c.LogLevel, err = parseLog(v); err != nil {
				return nil, err
			}
		default:
			return nil, errAt(keyNodes[i], "unknown key %q", k)
		}
	}
	if !haveName {
		return nil, errAt(root, "name is missing: the minter's name, as receipts record it in minted_by")
	}
	if !haveRepo {
		return nil, errAt(root, "repository is missing: the repository whose signed policy this minter serves, such as repository: acme/app")
	}
	if typeNode != nil && c.SigningKeyFile != "" {
		return nil, errAt(typeNode, "signing_key_type is for a key the minter generates, and signing_key_file supplies one: remove signing_key_type")
	}
	return c, nil
}

// checkListen applies the listen rule.
func checkListen(s string) error {
	host, port, err := splitHostPort(s)
	if err != nil {
		return err
	}
	if !portRule.MatchString(port) {
		return errors.New("bad port")
	}
	if n, _ := strconv.Atoi(port); n > 65535 {
		return errors.New("bad port")
	}
	if host == "" || host == "localhost" {
		return nil
	}
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" {
		return errors.New("bad host")
	}
	return nil
}

// splitHostPort splits host:port, with an IPv6 host in brackets, refusing anything else.
func splitHostPort(s string) (host, port string, err error) {
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]:")
		if end < 0 {
			return "", "", errors.New("bad address")
		}
		host, port = s[1:end], s[end+2:]
		if !strings.Contains(host, ":") {
			return "", "", errors.New("brackets are only for IPv6")
		}
		return host, port, nil
	}
	i := strings.LastIndexByte(s, ':')
	if i < 0 || strings.Contains(s[:i], ":") {
		return "", "", errors.New("bad address")
	}
	return s[:i], s[i+1:], nil
}

// absPath returns an absolute path, at most 4096 bytes, with no NUL and nothing to clean.
func absPath(n *yaml.Node, what string) (string, error) {
	s, err := yamlstrict.Str(n, what)
	if err != nil || !path.IsAbs(s) || len(s) > MaxPathLen || strings.ContainsRune(s, 0) || path.Clean(s) != s {
		return "", errAt(n, "%s must be an absolute path, at most 4096 bytes, with no '.', '..' or repeated '/'", what)
	}
	return s, nil
}

func proxies(n *yaml.Node) ([]netip.Prefix, error) {
	if n.Kind != yaml.SequenceNode {
		return nil, errAt(n, "trusted_proxies must be a list of CIDR ranges")
	}
	if len(n.Content) > MaxTrustedProxies {
		return nil, errAt(n, "trusted_proxies must have at most %d entries", MaxTrustedProxies)
	}
	out := []netip.Prefix{}
	seen := map[netip.Prefix]bool{}
	for _, e := range n.Content {
		s, err := yamlstrict.Str(e, "each entry of trusted_proxies")
		if err != nil {
			return nil, asError(err)
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return nil, errAt(e, "trusted_proxies entry %q is not a CIDR range such as 10.0.0.0/8", short(s))
		}
		if p.Masked() != p {
			return nil, errAt(e, "trusted_proxies entry %q has host bits set: write %s", short(s), p.Masked())
		}
		p, ok := narrowEnough(p)
		if !ok {
			return nil, errAt(e, "trusted_proxies: %s trusts nearly every address; list your proxies' own addresses (at most /8 for IPv4, /16 for IPv6)", short(s))
		}
		if seen[p] {
			return nil, errAt(e, "trusted_proxies lists %s twice", p)
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

// Minimum prefix lengths for a trusted proxy range (issue #24, clarification Q1 of milestone 5):
// a wider range lets nearly any client set the forwarded address and escape the per-address limit.
const (
	MinProxyBitsIPv4 = 8
	MinProxyBitsIPv6 = 16
)

// mappedIPv4 is the IPv4-mapped IPv6 space, ::ffff:0:0/96.
var mappedIPv4 = netip.MustParsePrefix("::ffff:0:0/96")

// narrowEnough reports whether p is narrow enough to trust, and returns it in the form the
// minter matches against: an IPv4-mapped IPv6 range is judged and stored as the IPv4 range it
// maps, since the minter unmaps every peer address. An IPv6 range wider than /96 that overlaps
// the mapped space covers all of IPv4, and is refused.
func narrowEnough(p netip.Prefix) (netip.Prefix, bool) {
	if p.Addr().Is4() {
		return p, p.Bits() >= MinProxyBitsIPv4
	}
	if p.Overlaps(mappedIPv4) {
		if p.Bits() < 96 {
			return p, false
		}
		v4 := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		return v4, v4.Bits() >= MinProxyBitsIPv4
	}
	return p, p.Bits() >= MinProxyBitsIPv6
}

// FixedFieldsDiffer names the settings that differ between c and other and that a running
// minter cannot change: name, repository, listen, signing_key_file, signing_key_type, and whether tls is set
// (milestone 5 FR-010). The tls file paths, trusted_proxies, limits and log level may change.
// The minter's trust load may read only fields named here, since a request pairs the trust and
// the configuration it read separately (internal/serve state.go).
func (c *Config) FixedFieldsDiffer(other *Config) []string {
	var d []string
	if c.Name != other.Name {
		d = append(d, "name")
	}
	if c.Repository != other.Repository {
		d = append(d, "repository")
	}
	if c.Listen != other.Listen {
		d = append(d, "listen")
	}
	if c.SigningKeyFile != other.SigningKeyFile {
		d = append(d, "signing_key_file")
	}
	if c.SigningKeyType != other.SigningKeyType {
		d = append(d, "signing_key_type")
	}
	if (c.TLS == nil) != (other.TLS == nil) {
		d = append(d, "tls")
	}
	return d
}

func parseTLS(n *yaml.Node) (*TLS, error) {
	keys, keyNodes, vals, err := yamlstrict.Mapping(n, "tls")
	if err != nil {
		return nil, asError(err)
	}
	t := &TLS{}
	for i, k := range keys {
		switch k {
		case "cert_file":
			if t.CertFile, err = absPath(vals[i], "tls.cert_file"); err != nil {
				return nil, err
			}
		case "key_file":
			if t.KeyFile, err = absPath(vals[i], "tls.key_file"); err != nil {
				return nil, err
			}
		default:
			return nil, errAt(keyNodes[i], "unknown key %q in tls: only cert_file and key_file", k)
		}
	}
	if t.CertFile == "" || t.KeyFile == "" {
		return nil, errAt(n, "tls needs both cert_file and key_file")
	}
	return t, nil
}

func parseLimits(n *yaml.Node, l *Limits) error {
	keys, keyNodes, vals, err := yamlstrict.Mapping(n, "limits")
	if err != nil {
		return asError(err)
	}
	for i, k := range keys {
		var dst *int
		switch k {
		case "per_token_per_minute":
			dst = &l.PerTokenPerMinute
		case "global_per_minute":
			dst = &l.GlobalPerMinute
		case "auth_failures_per_ip_per_minute":
			dst = &l.AuthFailuresPerIPPerMinute
		default:
			return errAt(keyNodes[i], "unknown key %q in limits", k)
		}
		v, err := yamlstrict.Uint(vals[i], "limits."+k, MaxLimit)
		if err != nil {
			return asError(err)
		}
		*dst = int(v)
	}
	return nil
}

func parseLog(n *yaml.Node) (string, error) {
	keys, keyNodes, vals, err := yamlstrict.Mapping(n, "log")
	if err != nil {
		return "", asError(err)
	}
	level := LevelInfo
	for i, k := range keys {
		if k != "level" {
			return "", errAt(keyNodes[i], "unknown key %q in log: only level", k)
		}
		s, err := yamlstrict.Str(vals[i], "log.level")
		if err != nil || (s != LevelDebug && s != LevelInfo && s != LevelWarn && s != LevelError) {
			return "", errAt(vals[i], "log.level must be debug, info, warn or error")
		}
		level = s
	}
	return level, nil
}

// short abbreviates a long value for a message.
func short(v string) string {
	if r := []rune(v); len(r) > 48 {
		return string(r[:44]) + "…"
	}
	return v
}
