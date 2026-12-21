package repopath

import (
	"os/exec"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestCheck_FR001_Rule: every clean path is accepted, whatever its characters; everything else is
// refused without quoting it.
func TestCheck_FR001_Rule(t *testing.T) {
	for _, p := range []string{"a", ".env.sops", "hosts/app-host-01/mail v2.env.sops", " leading", "trailing ", "hosts/a/mail(v2).env.sops",
		"a,b", "~a", "a+b@c", `a\b`, "hosts/café/日本.env.sops", "a#b!c$d&e'f\"g", "..a/b..", "a/...", strings.Repeat("a", MaxLen)} {
		if err := Check(p); err != nil {
			t.Errorf("%.40q refused: %v", p, err)
		}
	}
	for name, p := range map[string]string{"empty": "", "too long": strings.Repeat("a", MaxLen+1), "absolute": "/hosts/zz", "trailing slash": "hosts/zz/",
		"empty segment": "hosts//zz", "dot": "hosts/./zz", "dot-dot": "hosts/../zz", "only dot-dot": "..", "newline": "hosts/zz\n", "NUL": "zz\x00",
		"escape": "zz\x1b[31m", "DEL": "zz\x7f", "C1 control": "zz\u0085", "invalid UTF-8": "zz\xff"} {
		err := Check(p)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "zz") {
			t.Errorf("%s: the error quotes the path: %v", name, err)
		}
	}
}

// FuzzCheck: Check never panics, and what it accepts is valid text that stays inside the repository.
func FuzzCheck(f *testing.F) {
	for _, s := range []string{"a/b", "../a", "a\xff", "café"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if Check(p) != nil {
			return
		}
		if !utf8.ValidString(p) || strings.HasPrefix(p, "/") || strings.Contains("/"+p+"/", "/../") || strings.ContainsAny(p, "\x00\n\r") {
			t.Errorf("accepted %q", p)
		}
	})
}

// TestShellQuote_FR015: a shell reads back exactly the word given; a plain one is left as it is.
func TestShellQuote_FR015(t *testing.T) {
	if got := ShellQuote("hosts/app-host-01/.env.sops"); got != "hosts/app-host-01/.env.sops" {
		t.Errorf("a plain path is quoted: %s", got)
	}
	for _, v := range []string{"", "mail v2", "mail(v2)", "it's", "$(id)", "`id`", "~a", "a\\b", "*", "café"} {
		out, err := exec.Command("sh", "-c", "printf %s "+ShellQuote(v)).Output()
		if err != nil || string(out) != v {
			t.Errorf("%q came back as %q (%v)", v, out, err)
		}
	}
}
