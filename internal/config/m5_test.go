package config

import (
	"net/netip"
	"strings"
	"testing"
)

// TestConfig_FR026_TrustedProxiesTooBroad: an IPv4 range wider than /8 or an IPv6 range wider
// than /16 is refused naming its line; IPv4-mapped IPv6 ranges are judged as IPv4 and stored
// unmapped; a range covering all of the IPv4-mapped space is refused (clarification Q1).
func TestConfig_FR026_TrustedProxiesTooBroad(t *testing.T) {
	refused := []string{"0.0.0.0/0", "0.0.0.0/7", "128.0.0.0/1", "::/0", "2000::/15",
		"::ffff:0:0/96", "::ffff:0:0/103", "::fffe:0:0/95", "::/80"}
	for _, r := range refused {
		_, err := Parse([]byte("name: m\nrepository: a/b\ntrusted_proxies:\n  - 10.0.0.0/8\n  - \"" + r + "\"\n"))
		if err == nil {
			t.Errorf("%s accepted", r)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, "line 5:") || !strings.Contains(msg, "trusts nearly every address") ||
			!strings.Contains(msg, "at most /8 for IPv4, /16 for IPv6") {
			t.Errorf("%s: %q", r, msg)
		}
	}
	accepted := map[string]string{
		"10.0.0.0/8":            "10.0.0.0/8",
		"192.168.1.10/32":       "192.168.1.10/32",
		"2001:db8::/16":         "2001::/16",
		"::ffff:10.0.0.0/104":   "10.0.0.0/8",
		"::ffff:10.1.2.3/128":   "10.1.2.3/32",
		"2001:db8:1::/48":       "2001:db8:1::/48",
		"fe80::/64":             "fe80::/64",
		"172.16.0.0/12":         "172.16.0.0/12",
		"::1/128":               "::1/128",
		"::ffff:172.16.0.0/108": "172.16.0.0/12",
	}
	for in, want := range accepted {
		masked := netip.MustParsePrefix(in).Masked().String()
		c, err := Parse([]byte("name: m\nrepository: a/b\ntrusted_proxies: [\"" + masked + "\"]\n"))
		if err != nil {
			t.Errorf("%s refused: %v", masked, err)
			continue
		}
		if got := c.TrustedProxies[0].String(); got != want {
			t.Errorf("%s stored as %s, want %s", masked, got, want)
		}
	}
	if _, err := Parse([]byte("name: m\nrepository: a/b\ntrusted_proxies: [\"10.0.0.0/8\", \"::ffff:10.0.0.0/104\"]\n")); err == nil ||
		!strings.Contains(err.Error(), "twice") {
		t.Errorf("an IPv4 range and its mapped form were both accepted: %v", err)
	}
}

// TestConfig_FR010_FixedFieldsDiffer: the fields a reload may not change are named, and only
// those (data-model.md Operational configuration).
func TestConfig_FR010_FixedFieldsDiffer(t *testing.T) {
	base, err := Parse([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	if d := base.FixedFieldsDiffer(base); len(d) != 0 {
		t.Fatalf("identical configs differ in %v", d)
	}
	cases := map[string]string{
		"name":             strings.Replace(full, "name: mint-01", "name: mint-02", 1),
		"repository":       strings.Replace(full, "repository: acme/app", "repository: acme/other", 1),
		"listen":           strings.Replace(full, `listen: "127.0.0.1:8443"`, `listen: "127.0.0.1:8444"`, 1),
		"signing_key_file": strings.Replace(full, "signing_key_file: /keys/minter", "signing_key_file: /keys/other", 1),
		"tls":              strings.Replace(full, "tls:\n  cert_file: /tls/cert.pem\n  key_file: /tls/key.pem\n", "", 1),
	}
	generates := strings.Replace(full, "signing_key_file: /keys/minter\n", "", 1)
	if a, err := Parse([]byte(generates)); err != nil || a.SigningKeyType != KeyTypeHybrid {
		t.Errorf("the default key type: %v %v, want %s", a, err, KeyTypeHybrid)
	} else if b, err := Parse([]byte(generates + "signing_key_type: ed25519\n")); err != nil {
		t.Error(err)
	} else if d := a.FixedFieldsDiffer(b); len(d) != 1 || d[0] != "signing_key_type" {
		t.Errorf("signing_key_type changed: %q", d)
	}
	for field, text := range cases {
		c, err := Parse([]byte(text))
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		if d := base.FixedFieldsDiffer(c); len(d) != 1 || d[0] != field {
			t.Errorf("changing %s: FixedFieldsDiffer = %v", field, d)
		}
		if d := c.FixedFieldsDiffer(base); len(d) != 1 || d[0] != field {
			t.Errorf("changing %s back: FixedFieldsDiffer = %v", field, d)
		}
	}
	reloadable := strings.NewReplacer("10.0.0.0/8", "10.1.0.0/16", "per_token_per_minute: 5", "per_token_per_minute: 6",
		"level: debug", "level: info", "/tls/cert.pem", "/tls/cert2.pem", "/tls/key.pem", "/tls/key2.pem").Replace(full)
	c, err := Parse([]byte(reloadable))
	if err != nil {
		t.Fatal(err)
	}
	if d := base.FixedFieldsDiffer(c); len(d) != 0 {
		t.Errorf("reloadable changes reported as fixed: %v", d)
	}
}
