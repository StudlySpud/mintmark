package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestMint_FR002_BuildRequest: the request built from the flags, and each mistake caught locally
// with a message that names the argument but never echoes a malformed one (US1 AC2, F49).
func TestMint_FR002_BuildRequest(t *testing.T) {
	base := mintArgs{host: "app-host-01", service: "myapp"}
	with := func(secrets, comments, rotations []string) mintArgs {
		a := base
		a.secrets, a.comments, a.rotations = secrets, comments, rotations
		return a
	}
	req, err := buildRequest(with([]string{"MYAPP_A:hex", "MYAPP_B:alphanumeric:40", "MYAPP_C:uuid"},
		[]string{"MYAPP_B=the B key"}, []string{"allowed", "MYAPP_A=allowed"}))
	if err != nil {
		t.Fatal(err)
	}
	body := string(req.Body())
	for _, want := range []string{`{"name":"MYAPP_A","type":"hex","bytes":32,"rotation":"allowed"}`,
		`{"name":"MYAPP_B","type":"alphanumeric","length":40,"rotation":"allowed","comment":"the B key"}`,
		`{"name":"MYAPP_C","type":"uuid","rotation":"allowed"}`} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s:\n%s", want, body)
		}
	}

	canary := testkit.Canary("arg")
	for _, c := range []struct {
		what                         string
		secrets, comments, rotations []string
		host, service                string
		want                         string
	}{
		{"no secret", nil, nil, []string{"allowed"}, "", "", "at least one --secret"},
		{"no rotation", []string{"MYAPP_A:hex", "MYAPP_B:hex"}, nil, []string{"MYAPP_A=allowed"}, "", "", "no rotation for MYAPP_B"},
		{"global twice", []string{"MYAPP_A:hex"}, nil, []string{"allowed", "forbidden"}, "", "", "twice, with different values"},
		{"per name twice", []string{"MYAPP_A:hex"}, nil, []string{"MYAPP_A=allowed", "MYAPP_A=forbidden"}, "", "", "MYAPP_A is given twice"},
		{"conflict", []string{"MYAPP_A:hex"}, nil, []string{"forbidden", "MYAPP_A=allowed"}, "", "", "conflicts"},
		{"rotation value", []string{"MYAPP_A:hex"}, nil, []string{"sometimes"}, "", "", "--rotation must be"},
		{"rotation unknown name", []string{"MYAPP_A:hex"}, nil, []string{"MYAPP_Z=allowed"}, "", "", "MYAPP_Z, which is not"},
		{"bad name", []string{canary + ":hex"}, nil, []string{"allowed"}, "", "", "--secret number 1: the name must match"},
		{"bad type", []string{"MYAPP_A:" + canary}, nil, []string{"allowed"}, "", "", "the type must be one of"},
		{"bad size", []string{"MYAPP_A:hex:" + canary}, nil, []string{"allowed"}, "", "", "a number from 16 to 128"},
		{"size too big", []string{"MYAPP_A:hex:129"}, nil, []string{"allowed"}, "", "", "a number from 16 to 128"},
		{"size for uuid", []string{"MYAPP_A:uuid:32"}, nil, []string{"allowed"}, "", "", "takes no size"},
		{"duplicate", []string{"MYAPP_A:hex", "MYAPP_A:hex"}, nil, []string{"allowed"}, "", "", "given twice"},
		{"SOPS_ prefix", []string{"SOPS_A:hex"}, nil, []string{"allowed"}, "", "", "must not start with SOPS_"},
		{"comment unknown", []string{"MYAPP_A:hex"}, []string{canary + "=x"}, []string{"allowed"}, "", "", "not one of the --secret names"},
		{"comment twice", []string{"MYAPP_A:hex"}, []string{"MYAPP_A=x", "MYAPP_A=y"}, []string{"allowed"}, "", "", "given twice"},
		{"comment control char", []string{"MYAPP_A:hex"}, []string{"MYAPP_A=a\x1bb"}, []string{"allowed"}, "", "", "--comment for MYAPP_A must be 1 to 200 printable"},
		{"bad host", []string{"MYAPP_A:hex"}, nil, []string{"allowed"}, "App_Host", "", "--host must match"},
		{"bad service", []string{"MYAPP_A:hex"}, nil, []string{"allowed"}, "", "My_App", "--service must match"},
	} {
		a := with(c.secrets, c.comments, c.rotations)
		if c.host != "" {
			a.host = c.host
		}
		if c.service != "" {
			a.service = c.service
		}
		_, err := buildRequest(a)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.what, err, c.want)
			continue
		}
		if strings.Contains(err.Error(), canary) {
			t.Errorf("%s: the error echoes the argument: %v", c.what, err)
		}
	}
}

// TestMint_FR007_TokenSources: MINTMARK_TOKEN, else --token-file; both is an error; neither sends
// no token; a malformed token, from either, is refused without being shown.
func TestMint_FR007_TokenSources(t *testing.T) {
	good := "mmk_tok_" + strings.Repeat("a", 22) + "_" + strings.Repeat("b", 43)
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == mintTokenEnv {
				return v
			}
			return ""
		}
	}
	dir := t.TempDir()
	file := func(content string) string {
		p := filepath.Join(dir, strings.ReplaceAll(t.Name(), "/", "_")+content[:1]+".tok")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if tok, err := readToken("", env(good)); err != nil || tok != good {
		t.Errorf("env: %q %v", tok, err)
	}
	if tok, err := readToken("", env("")); err != nil || tok != "" {
		t.Errorf("neither: %q %v", tok, err)
	}
	if tok, err := readToken(file(good+"\n"), env("")); err != nil || tok != good {
		t.Errorf("file: %q %v", tok, err)
	}
	if _, err := readToken(file(good), env(good)); err == nil || !strings.Contains(err.Error(), "both set") {
		t.Errorf("both: %v", err)
	}
	canary := testkit.Canary("tok")
	for _, c := range []struct{ file, env string }{
		{file("x" + canary + "\n"), ""}, {file(good + "\n" + good + "\n"), ""}, {file(good + "\r\n"), ""}, {"", canary},
		{filepath.Join(dir, "missing"), ""},
	} {
		_, err := readToken(c.file, env(c.env))
		if err == nil || strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), good) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
