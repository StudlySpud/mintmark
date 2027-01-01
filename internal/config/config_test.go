package config

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// full is a configuration with every key of the contract.
const full = `name: mint-01
repository: acme/app
listen: "127.0.0.1:8443"
signing_key_file: /keys/minter
trusted_proxies:
  - 10.0.0.0/8
  - "fd00:1234::/32"
tls:
  cert_file: /tls/cert.pem
  key_file: /tls/key.pem
limits:
  per_token_per_minute: 5
  global_per_minute: 1000000
  auth_failures_per_ip_per_minute: 1
log:
  level: debug
`

// TestParse_Full: every key parses into its field.
func TestParse_Full(t *testing.T) {
	c, err := Parse([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Name: "mint-01", Listen: "127.0.0.1:8443", SigningKeyFile: "/keys/minter",
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00:1234::/32")},
		TLS:            &TLS{CertFile: "/tls/cert.pem", KeyFile: "/tls/key.pem"},
		Limits:         Limits{PerTokenPerMinute: 5, GlobalPerMinute: 1_000_000, AuthFailuresPerIPPerMinute: 1},
		LogLevel:       LevelDebug,
	}
	if c.Name != want.Name || c.Repository != "acme/app" || c.Listen != want.Listen || c.SigningKeyFile != want.SigningKeyFile ||
		len(c.TrustedProxies) != 2 || c.TrustedProxies[0] != want.TrustedProxies[0] || c.TrustedProxies[1] != want.TrustedProxies[1] ||
		*c.TLS != *want.TLS || c.Limits != want.Limits || c.LogLevel != want.LogLevel {
		t.Errorf("got %+v", c)
	}
}

// TestParse_Defaults: only name is required; the rest take the contract's defaults.
func TestParse_Defaults(t *testing.T) {
	c, err := Parse([]byte("name: mint-01\nrepository: acme/app\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.SigningKeyFile != "" || c.TrustedProxies == nil || len(c.TrustedProxies) != 0 ||
		c.TLS != nil || c.Limits != (Limits{30, 120, 10}) || c.LogLevel != LevelInfo {
		t.Errorf("defaults %+v", c)
	}
	// A partial limits mapping keeps the other defaults.
	c, err = Parse([]byte("name: m\nrepository: a/b\nlimits:\n  global_per_minute: 7\n"))
	if err != nil || c.Limits != (Limits{30, 7, 10}) {
		t.Errorf("partial limits: %+v %v", c, err)
	}
}

// TestParse_Listen: the accepted listen forms.
func TestParse_Listen(t *testing.T) {
	for _, l := range []string{":8080", ":1", ":65535", "0.0.0.0:80", "127.0.0.1:8080", "localhost:8080", "[::1]:8080", "[::]:8080"} {
		if _, err := Parse([]byte("name: m\nrepository: a/b\nlisten: \"" + l + "\"\n")); err != nil {
			t.Errorf("%s: %v", l, err)
		}
	}
}

// TestParse_Refused: every rule fails its counterexamples, naming the key and line.
func TestParse_Refused(t *testing.T) {
	cases := map[string]struct {
		doc, key string
		line     int
	}{
		"empty":               {"", "empty", 0},
		"not a mapping":       {"- name\n", "mapping", 1},
		"name missing":        {"listen: \":1\"\nrepository: a/b\n", "name is missing", 1},
		"repository missing":  {"name: m\n", "repository is missing", 1},
		"repository one part": {"name: m\nrepository: app\n", "repository", 2},
		"repository URL":      {"name: m\nrepository: https://github.com/a/b\n", "repository", 2},
		"repository null":     {"name: m\nrepository:\n", "repository", 2},
		"name uppercase":      {"name: Mint\n", "name", 1},
		"name leading dash":   {"name: -m\n", "name", 1},
		"name too long":       {"name: " + strings.Repeat("a", 64) + "\n", "name", 1},
		"name a number":       {"name: [m]\n", "name", 1},
		"name null":           {"name:\n", "name", 1},
		"unknown key":         {"name: m\nrepository: a/b\ncolour: blue\n", `"colour"`, 3},
		"duplicate key":       {"name: m\nrepository: a/b\nname: n\n", "twice", 3},
		"anchor":              {"name: &a m\n", "anchor", 1},
		"alias":               {"name: m\nrepository: a/b\nlog: &l {level: info}\n", "anchor", 3},
		"tag":                 {"name: !!str m\n", "tag", 1},
		"merge":               {"name: m\nrepository: a/b\nlog:\n  <<: {level: info}\n", "merge", 4},
		"block scalar":        {"name: |\n  m\n", "block", 1},
		"CR":                  {"name: m\r\n", "carriage return", 1},
		"two documents":       {"name: m\nrepository: a/b\n---\nname: n\n", "one YAML document", 3},
		"over 64 KiB":         {"name: m\nrepository: a/b\n#" + strings.Repeat("x", MaxSize) + "\n", "64 KiB", 0},
		"bad UTF-8":           {"name: m\nrepository: a/b\n# \xff\n", "UTF-8", 0},
		"listen no port":      {"name: m\nrepository: a/b\nlisten: \"127.0.0.1\"\n", "listen", 3},
		"listen port 0":       {"name: m\nrepository: a/b\nlisten: \":0\"\n", "listen", 3},
		"listen port 65536":   {"name: m\nrepository: a/b\nlisten: \":65536\"\n", "listen", 3},
		"listen leading 0":    {"name: m\nrepository: a/b\nlisten: \":080\"\n", "listen", 3},
		"listen hostname":     {"name: m\nrepository: a/b\nlisten: \"example.com:80\"\n", "listen", 3},
		"listen bare v6":      {"name: m\nrepository: a/b\nlisten: \"::1:80\"\n", "listen", 3},
		"listen v4 brackets":  {"name: m\nrepository: a/b\nlisten: \"[127.0.0.1]:80\"\n", "listen", 3},
		"listen zone":         {"name: m\nrepository: a/b\nlisten: \"[fe80::1%eth0]:80\"\n", "listen", 3},
		"listen a number":     {"name: m\nrepository: a/b\nlisten: 8080\n", "", 3},
		"key file relative":   {"name: m\nrepository: a/b\nsigning_key_file: keys/minter\n", "signing_key_file", 3},
		"key file unclean":    {"name: m\nrepository: a/b\nsigning_key_file: /keys/../minter\n", "signing_key_file", 3},
		"key file trailing":   {"name: m\nrepository: a/b\nsigning_key_file: /keys/\n", "signing_key_file", 3},
		"key type unknown":    {"name: m\nrepository: a/b\nsigning_key_type: rsa\n", "mldsa44-ed25519", 3},
		"key type ssh name":   {"name: m\nrepository: a/b\nsigning_key_type: ssh-ed25519\n", "signing_key_type", 3},
		"key type and file":   {"name: m\nrepository: a/b\nsigning_key_type: ed25519\nsigning_key_file: /keys/minter\n", "signing_key_file supplies one", 3},
		"proxies not list":    {"name: m\nrepository: a/b\ntrusted_proxies: 10.0.0.0/8\n", "trusted_proxies", 3},
		"proxy not CIDR":      {"name: m\nrepository: a/b\ntrusted_proxies: [10.0.0.1]\n", "trusted_proxies", 3},
		"proxy host bits":     {"name: m\nrepository: a/b\ntrusted_proxies: [10.0.0.1/8]\n", "10.0.0.0/8", 3},
		"proxy duplicate":     {"name: m\nrepository: a/b\ntrusted_proxies: [10.0.0.0/8, 10.0.0.0/8]\n", "twice", 3},
		"proxies too many":    {"name: m\nrepository: a/b\ntrusted_proxies: [" + strings.Repeat("10.0.0.0/8,", 64) + "10.0.0.0/8]\n", "at most 64", 3},
		"tls one file":        {"name: m\nrepository: a/b\ntls:\n  cert_file: /c\n", "both", 4},
		"tls relative":        {"name: m\nrepository: a/b\ntls:\n  cert_file: c\n  key_file: /k\n", "tls.cert_file", 4},
		"tls unknown":         {"name: m\nrepository: a/b\ntls:\n  cert_file: /c\n  key_file: /k\n  ca: /a\n", `"ca"`, 6},
		"tls not mapping":     {"name: m\nrepository: a/b\ntls: on\n", "tls", 3},
		"limit zero":          {"name: m\nrepository: a/b\nlimits:\n  global_per_minute: 0\n", "limits.global_per_minute", 4},
		"limit negative":      {"name: m\nrepository: a/b\nlimits:\n  global_per_minute: -1\n", "limits.global_per_minute", 4},
		"limit too big":       {"name: m\nrepository: a/b\nlimits:\n  global_per_minute: 1000001\n", "limits.global_per_minute", 4},
		"limit quoted":        {"name: m\nrepository: a/b\nlimits:\n  global_per_minute: \"5\"\n", "limits.global_per_minute", 4},
		"limit float":         {"name: m\nrepository: a/b\nlimits:\n  global_per_minute: 5.0\n", "limits.global_per_minute", 4},
		"limit underscore":    {"name: m\nrepository: a/b\nlimits:\n  global_per_minute: 1_000\n", "limits.global_per_minute", 4},
		"limit unknown":       {"name: m\nrepository: a/b\nlimits:\n  burst: 5\n", `"burst"`, 4},
		"log level unknown":   {"name: m\nrepository: a/b\nlog:\n  level: trace\n", "log.level", 4},
		"log level upper":     {"name: m\nrepository: a/b\nlog:\n  level: INFO\n", "log.level", 4},
		"log unknown":         {"name: m\nrepository: a/b\nlog:\n  format: json\n", `"format"`, 4},
		"log not mapping":     {"name: m\nrepository: a/b\nlog: debug\n", "log", 3},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(c.doc))
			if err == nil {
				t.Fatal("accepted")
			}
			msg := err.Error()
			if !strings.HasPrefix(msg, "mintmark.yaml") || !strings.Contains(msg, c.key) {
				t.Errorf("%q does not name %q", msg, c.key)
			}
			if c.line > 0 && !strings.Contains(msg, "line "+strconv.Itoa(c.line)+":") {
				t.Errorf("%q is not on line %d", msg, c.line)
			}
		})
	}
}

// FuzzConfigParse: no input panics, and anything accepted has a valid name and a listen address
// that passes its own rule.
func FuzzConfigParse(f *testing.F) {
	f.Add([]byte(full))
	f.Add([]byte("name: m\nrepository: a/b\n"))
	f.Add([]byte("name: m\nrepository: a/b\nlisten: \"[::1]:1\"\n"))
	f.Add([]byte("name: m\nrepository: a/b\ntrusted_proxies: [\"::ffff:10.0.0.0/104\", \"0.0.0.0/0\"]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			return
		}
		if !nameRule.MatchString(c.Name) || checkListen(c.Listen) != nil {
			t.Fatalf("accepted %+v", c)
		}
		for _, p := range c.TrustedProxies {
			if p.Addr().Is4In6() || (p.Addr().Is4() && p.Bits() < MinProxyBitsIPv4) ||
				(p.Addr().Is6() && p.Bits() < MinProxyBitsIPv6) {
				t.Fatalf("accepted the trusted proxy range %s (issue #24)", p)
			}
		}
	})
}
