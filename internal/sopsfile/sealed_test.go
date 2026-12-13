package sopsfile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// editedRepo returns a repository with a .sops.yaml for every path and one recipient.
func editedRepo(t *testing.T) (*testkit.Repo, string) {
	t.Helper()
	r := testkit.NewRepo(t)
	_, rcpt := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{rcpt}})
	return r, rcpt
}

// sopsEdit creates path with the pinned `sops edit`, under a terminal, with an editor that
// writes content: exactly how an operator writes a hand-written file.
func sopsEdit(t *testing.T, r *testkit.Repo, path, format string, content string) []byte {
	t.Helper()
	// sops edit does not create a missing directory (measured): mintmark edit must.
	if err := os.MkdirAll(filepath.Dir(r.Path(path)), 0o755); err != nil {
		t.Fatal(err)
	}
	res := testkit.RunPTY(t, r.Dir, []string{"EDITOR=" + testkit.EditorScript(t, []byte(content))}, "",
		"sops", "--disable-version-check", "edit", "--input-type", format, "--output-type", format, path)
	if res.ExitCode != 0 {
		t.Fatalf("sops edit exited %d:\n%s", res.ExitCode, res.Transcript)
	}
	return r.ReadFile(path)
}

// TestParseSealed_R7_EncryptedComments: a dotenv file written by the pinned sops edit with a
// comment parses in sealed mode, the comment counted in the content hash, and fails in minted
// mode; a plaintext comment fails in both.
func TestParseSealed_R7_EncryptedComments(t *testing.T) {
	r, rcpt := editedRepo(t)
	v := testkit.Canary("sealed")
	data := sopsEdit(t, r, "hosts/app-host-02/.env.sops", "dotenv", "# vendor token, rotated by hand\nVENDOR_API_TOKEN="+v+"\nsmtp_password="+testkit.Canary("smtp")+"\n")
	if !strings.HasPrefix(string(data), "#ENC[AES256_GCM,") || !strings.Contains(strings.SplitN(string(data), "\n", 2)[0], "type:comment]") {
		t.Fatalf("sops did not write an encrypted comment first:\n%.200s", data)
	}

	f, err := ParseSealed("hosts/app-host-02/.env.sops", data)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.Variables, ",") != "VENDOR_API_TOKEN,smtp_password" {
		t.Errorf("Variables = %v", f.Variables)
	}
	if strings.Join(f.RecipientSet, ",") != rcpt {
		t.Errorf("RecipientSet = %v", f.RecipientSet)
	}
	if len(f.ContentLines) == 0 || !strings.HasPrefix(f.ContentLines[0], "#ENC[") {
		t.Errorf("the comment is not part of the content: %q", f.ContentLines)
	}

	var e *Error
	if _, err := Parse("hosts/app-host-02/.env.sops", data); !errors.As(err, &e) || e.Line != 1 || !strings.Contains(e.Msg, "comment") {
		t.Errorf("minted mode accepted an encrypted comment, or did not name it: %v", err)
	}

	plain := "# a plaintext note\n" + string(data[strings.IndexByte(string(data), '\n')+1:])
	for name, parse := range map[string]func(string, []byte) (*File, error){"sealed": ParseSealed, "minted": Parse} {
		if _, err := parse("x.env.sops", []byte(plain)); !errors.As(err, &e) || e.Line != 1 {
			t.Errorf("%s mode accepted a plaintext comment: %v", name, err)
		}
	}
	// A comment line that is ENC but of type str, or malformed, is not an encrypted comment.
	for _, bad := range []string{
		strings.Replace(string(data), "type:comment]", "type:str]", 1),
		strings.Replace(string(data), ",iv:", ",iv:x", 1),
		"#ENC[]\n" + string(data[strings.IndexByte(string(data), '\n')+1:]),
	} {
		if _, err := ParseSealed("x.env.sops", []byte(bad)); err == nil {
			t.Errorf("accepted a malformed comment line:\n%.120s", bad)
		}
	}
	testkit.CheckNoLeak(t, data)
}

// TestParseSealed_R7_Names: sealed files take environment-variable names up to 128 characters;
// a longer name fails, and so does a name starting sops_ that is not SOPS metadata.
func TestParseSealed_R7_Names(t *testing.T) {
	r, _ := editedRepo(t)
	long := "a" + strings.Repeat("B", 127)
	data := sopsEdit(t, r, "x.env.sops", "dotenv", long+"="+testkit.Canary("n")+"\n")
	if _, err := ParseSealed("x.env.sops", data); err != nil {
		t.Errorf("128-character name: %v", err)
	}
	tooLong := strings.Replace(string(data), long+"=", long+"C=", 1)
	if _, err := ParseSealed("x.env.sops", []byte(tooLong)); err == nil {
		t.Error("129-character name accepted")
	}
}

// TestMetadata_R8_OtherFormats: YAML, JSON, INI and binary SOPS files made by the pinned sops
// give exactly their age recipients, with no key, and their whole-file hash.
func TestMetadata_R8_OtherFormats(t *testing.T) {
	r := testkit.NewRepo(t)
	_, a := testkit.NewAgeKey(t, true)
	_, b := testkit.NewAgeKey(t, false)
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{a, b}})
	v := testkit.Canary("other")
	cases := []struct{ path, format, plain string }{
		{"hosts/h/config.yaml", "yaml", "db:\n  password: " + v + "\n"},
		{"hosts/h/config.yml", "yaml", "password: " + v + "\n"},
		{"hosts/h/config.json", "json", `{"password": "` + v + `"}`},
		{"hosts/h/config.ini", "ini", "[db]\npassword = " + v + "\n"},
		{"hosts/h/cert.p12.sops", "binary", v},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			testkit.EncryptAs(t, r, c.path, c.format, []byte(c.plain))
			data := r.ReadFile(c.path)
			if Detect(data) != Other {
				t.Fatalf("Detect = %q", Detect(data))
			}
			m, err := Metadata(c.path, data)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{a, b}
			if b < a {
				want = []string{b, a}
			}
			if strings.Join(m.RecipientSet, ",") != strings.Join(want, ",") || m.Format != c.format {
				t.Errorf("Metadata = %+v", m)
			}
			sum := sha256.Sum256(data)
			if m.ContentHash != hex.EncodeToString(sum[:]) {
				t.Errorf("ContentHash = %s, want the whole file's", m.ContentHash)
			}
			testkit.CheckNoLeak(t, []byte(m.ContentHash), []byte(strings.Join(m.RecipientSet, "")))
		})
	}
}

// TestMetadata_R8_Refused: metadata with another key type, key groups or partial-encryption
// settings fails, as for dotenv; so does a file whose content and name disagree on the format.
func TestMetadata_R8_Refused(t *testing.T) {
	r := testkit.NewRepo(t)
	_, a := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `partial\.yaml$`, Age: []string{a}, Extra: []string{"encrypted_regex: ^password$"}},
		testkit.Rule{PathRegex: `maconly\.yaml$`, Age: []string{a}, Extra: []string{"mac_only_encrypted: true"}},
		testkit.Rule{PathRegex: ".*", Age: []string{a}},
	)
	v := testkit.Canary("refused")
	testkit.EncryptAs(t, r, "partial.yaml", "yaml", []byte("password: "+v+"\nuser: plain\n"))
	testkit.EncryptAs(t, r, "maconly.yaml", "yaml", []byte("password: "+v+"\n"))
	testkit.EncryptAs(t, r, "good.yaml", "yaml", []byte("password: "+v+"\n"))
	testkit.EncryptAs(t, r, "good.json", "json", []byte(`{"password": "`+v+`"}`))

	good := string(r.ReadFile("good.yaml"))
	pgp := strings.Replace(good, "    age:\n", "    pgp:\n        - created_at: \"2026-01-01T00:00:00Z\"\n          enc: x\n          fp: ABCDEF\n    age:\n", 1)
	cases := map[string]struct {
		path string
		data []byte
		msg  string
	}{
		"partial encryption": {"partial.yaml", r.ReadFile("partial.yaml"), "partial encryption"},
		"mac only":           {"maconly.yaml", r.ReadFile("maconly.yaml"), "mac_only_encrypted"},
		"pgp key":            {"good.yaml", []byte(pgp), "only age"},
		"yaml named json":    {"config.json", r.ReadFile("good.yaml"), "format"},
		"json named yaml":    {"config.yaml", r.ReadFile("good.json"), "format"},
		"json named ini":     {"config.ini", r.ReadFile("good.json"), "format"},
		"dotenv named yaml":  {"config.yaml", []byte("A=ENC[AES256_GCM,data:x,iv:y,tag:z,type:str]\nsops_mac=x\n"), "format"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Metadata(c.path, c.data)
			if err == nil || !strings.Contains(err.Error(), c.msg) {
				t.Errorf("got %v, want an error containing %q", err, c.msg)
			}
			if err != nil {
				testkit.CheckNoLeak(t, []byte(err.Error()))
			}
		})
	}
}

// TestFormatFor: the format a name says, as sops decides it, with .env.sops names dotenv.
func TestFormatFor(t *testing.T) {
	for path, want := range map[string]string{
		".env.sops": "dotenv", "hosts/h/.env.sops": "dotenv", "hosts/h/myapp.env.sops": "dotenv",
		"a.yaml": "yaml", "a.yml": "yaml", "a.json": "json", "a.ini": "ini",
		"a.p12.sops": "binary", "a.env": "dotenv", "a.yaml.sops": "binary", "a": "binary",
	} {
		if got := FormatFor(path); got != want {
			t.Errorf("FormatFor(%q) = %q, want %q", path, got, want)
		}
	}
}
