package sopsfile

import (
	"slices"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestFindReadable_FR001_FR002: files the pinned sops encrypted, with every kind of value it
// knows. The keys whose name says so are listed, once each; nothing else is, so an ordinary file is
// never refused; and a plaintext value or comment added by hand is found.
func TestFindReadable_FR001_FR002(t *testing.T) {
	r := testkit.NewRepo(t)
	_, a := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{a}})
	v := testkit.Canary("readable")

	yaml := "# top comment\nsmtp:\n  password: " + v + " # inline\n  port: 587\n  on: true\n  ratio: 1.5\n" +
		"  when: 2026-01-02T03:04:05Z\n  empty: \"\"\n  nothing: null\n  none: []\n  emap: {}\n" +
		"  blob: |\n    " + v + "\n    line2\n" +
		"note_unencrypted: " + v + "\nempty_unencrypted: \"\"\n" +
		"group_unencrypted:\n  # inner comment\n  a: 1\n  b: " + v + "\n" +
		"list:\n  - " + v + "\n  - k: " + v + "\n    z_unencrypted: 3\n  # list comment\n  - \"\"\n"
	yamlNamed := []string{"note_unencrypted", "group_unencrypted", "list[1].z_unencrypted"}
	for _, c := range []struct {
		name, path, format, plain string
		named                     []string
	}{
		{"yaml", "hosts/h/config.yaml", "yaml", yaml, yamlNamed},
		{"yaml documents", "hosts/h/two.yml", "yaml", yaml + "---\nb: " + v + "\nc_unencrypted: x\n", append(slices.Clone(yamlNamed), "c_unencrypted")},
		{"yaml, nothing readable", "hosts/h/plain.yaml", "yaml", "k: " + v + "\n", nil},
		{"json", "hosts/h/config.json", "json",
			`{"a":"` + v + `","n":12,"f":1.5,"b":false,"z":null,"e":"","l":["x",{"q_unencrypted":true}],"o":{"p":{}}}`, []string{"l[1].q_unencrypted"}},
		{"ini", "hosts/h/config.ini", "ini",
			"; note\n[db]\npassword = " + v + "\nempty =\nuser_unencrypted = bob\n[grp_unencrypted]\nx = 1\n",
			[]string{"db.user_unencrypted", "grp_unencrypted"}},
		{"binary", "hosts/h/cert.p12.sops", "binary", v, nil},
		{"odd key", "hosts/h/odd.yaml", "yaml", "\"a\\u001b[31m b_unencrypted\": 1\nk: " + v + "\n", []string{`"a\x1b[31m b_unencrypted"`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			testkit.EncryptAs(t, r, c.path, c.format, []byte(c.plain))
			data := r.ReadFile(c.path)
			if _, err := Metadata(c.path, data); err != nil {
				t.Fatal(err)
			}
			got, err := FindReadable(c.path, data)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Named, c.named) || len(got.Unexpected) != 0 {
				t.Errorf("Named %q, want %q; Unexpected %q, want none", got.Named, c.named, got.Unexpected)
			}
			testkit.CheckNoLeak(t, []byte(strings.Join(got.Named, "\n")))
		})
	}

	enc := string(r.ReadFile("hosts/h/plain.yaml"))
	encLine, rest, _ := strings.Cut(enc, "\n")
	encVal := strings.TrimPrefix(encLine, "k: ")
	js := string(func() []byte {
		testkit.EncryptAs(t, r, "hosts/h/p.json", "json", []byte(`{"k":"`+v+`"}`))
		return r.ReadFile("hosts/h/p.json")
	}())
	testkit.EncryptAs(t, r, "hosts/h/p.ini", "ini", []byte("[db]\nk = "+v+"\n"))
	ini := string(r.ReadFile("hosts/h/p.ini"))
	for _, c := range []struct {
		name, path, data  string
		named, unexpected []string
	}{
		{"yaml string", "x.yaml", "extra: " + v + "\n" + enc, nil, []string{"extra"}},
		{"yaml number", "x.yaml", "a:\n    b:\n        - 1\n" + enc, nil, []string{"a.b[0]"}},
		{"yaml false", "x.yaml", "off: false\n" + enc, nil, []string{"off"}},
		{"text after the ciphertext", "x.yaml", "k: \"" + encVal + v + "\"\n" + rest, nil, []string{"k"}},
		{"text shaped like ciphertext", "x.yaml", "k: ENC[AES256_GCM,data:" + v + ",iv:AA==,tag:AA==,type:str]\n" + rest, nil, []string{"k"}},
		{"yaml comment", "x.yaml", "# " + v + "\n" + enc, []string{"a comment"}, nil},
		{"yaml inner comment", "x.yaml", "a:\n    # " + v + "\n    b: \"\"\n" + enc, []string{"a comment in a"}, nil},
		{"json", "x.json", strings.Replace(js, "{", `{"extra": "`+v+`",`, 1), nil, []string{"extra"}},
		{"ini", "x.ini", strings.Replace(ini, "[db]\n", "[db]\nextra = "+v+"\n", 1), nil, []string{"db.extra"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := FindReadable(c.path, []byte(c.data))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Named, c.named) || !slices.Equal(got.Unexpected, c.unexpected) {
				t.Errorf("Named %q Unexpected %q, want %q and %q", got.Named, got.Unexpected, c.named, c.unexpected)
			}
			testkit.CheckNoLeak(t, []byte(strings.Join(append(got.Named, got.Unexpected...), "\n")))
		})
	}
	if _, err := FindReadable("x.yaml", []byte("k: [\n"+v)); err == nil || strings.Contains(err.Error(), v) {
		t.Errorf("a file sops cannot load: %v", err)
	}
	if _, err := FindReadable("x.env.sops", nil); err == nil {
		t.Error("a dotenv file was accepted")
	}
}
