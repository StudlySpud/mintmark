package client

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// TestServerURL_FR033_PlainHTTPRule: research R3. https always; http to this machine always;
// http to another machine only with --allow-http or MINTMARK_ALLOW_HTTP=1; any other value of
// the variable is refused, naming it.
func TestServerURL_FR033_PlainHTTPRule(t *testing.T) {
	for _, c := range []struct {
		raw   string
		flag  bool
		env   string
		ok    bool
		warn  string // substring of the warning, "" for none
		error string
	}{
		{"https://mint.example.com", false, "", true, "", ""},
		{"https://mint.example.com/", false, "", true, "", ""},
		{"https://mint.example.com/prefix/", false, "", true, "", ""},
		{"http://localhost:8443", false, "", true, "", ""},
		{"http://127.0.0.1:8443", false, "", true, "", ""},
		{"http://[::1]:8443", false, "", true, "", ""},
		{"http://mint.lan:8443", false, "", false, "", "--allow-http"},
		{"http://mint.lan:8443", false, "", false, "", "MINTMARK_ALLOW_HTTP=1"},
		{"http://mint.lan:8443", true, "", true, "--allow-http", ""},
		{"http://mint.lan:8443", false, "1", true, "MINTMARK_ALLOW_HTTP=1", ""},
		{"http://mint.lan:8443", true, "1", true, "--allow-http", ""},
		{"http://mint.lan:8443", false, "yes", false, "", "MINTMARK_ALLOW_HTTP"},
		{"https://mint.example.com", false, "true", false, "", "MINTMARK_ALLOW_HTTP"},
		{"http://mint.lan:8443", false, "0", false, "", "MINTMARK_ALLOW_HTTP"},
		{"ftp://mint.example.com", false, "", false, "", "https://"},
		{"mint.example.com", false, "", false, "", "URL"},
		{"https://user@mint.example.com", false, "", false, "", "user name"},
		{"https://mint.example.com/?a=b", false, "", false, "", "query"},
		{"https://mint.example.com/#f", false, "", false, "", "fragment"},
		{"", false, "", false, "", "URL"},
		{"https://:443", false, "", false, "", "URL"},
	} {
		u, err := ServerURL(c.raw, c.flag, env(map[string]string{AllowHTTPEnv: c.env}))
		if (err == nil) != c.ok {
			t.Errorf("%q flag=%v env=%q: err %v, want ok %v", c.raw, c.flag, c.env, err, c.ok)
			continue
		}
		if err != nil {
			if !strings.Contains(err.Error(), c.error) {
				t.Errorf("%q env=%q: error %q does not name %q", c.raw, c.env, err, c.error)
			}
			continue
		}
		w := u.Warning("checking", "the answer is not authenticated and could be forged")
		if (w == "") != (c.warn == "") || !strings.Contains(w, c.warn) {
			t.Errorf("%q flag=%v env=%q: warning %q, want one naming %q", c.raw, c.flag, c.env, w, c.warn)
		}
		if strings.HasSuffix(u.String(), "/") {
			t.Errorf("%q: kept a trailing slash: %s", c.raw, u)
		}
	}
}

// TestServerURL_FR033_WarningEveryCall: the warning names the host and is one line.
func TestServerURL_FR033_WarningEveryCall(t *testing.T) {
	u, err := ServerURL("http://mint.invalid:1", true, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	w := u.Warning("checking", "the answer is not authenticated and could be forged")
	want := "warning: --allow-http: checking mint.invalid:1 over plain http://, so the answer is not authenticated and could be forged"
	if w != want {
		t.Errorf("warning %q, want %q", w, want)
	}
	if strings.Contains(w, "\n") {
		t.Error("the warning is more than one line")
	}
}
