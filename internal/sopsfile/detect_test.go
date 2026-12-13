package sopsfile

import (
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

func TestDetect_R9_SOPSFilesUnderAnyName(t *testing.T) {
	r := testkit.NewRepo(t)
	_, rc := testkit.NewAgeKey(t, false)
	r.WriteSopsYAML(testkit.Rule{PathRegex: `.*`, Age: []string{rc}})
	testkit.Encrypt(t, r, "renamed.txt", "A_KEY", testkit.Canary("a"))
	testkit.EncryptAs(t, r, "a.yaml", "yaml", []byte("k: "+testkit.Canary("y")+"\n"))
	testkit.EncryptAs(t, r, "b", "json", []byte(`{"k":"`+testkit.Canary("j")+`"}`))
	testkit.EncryptAs(t, r, "c.env.sops", "ini", []byte("[s]\nk = "+testkit.Canary("i")+"\n"))
	testkit.EncryptAs(t, r, "d.bin", "binary", []byte(testkit.Canary("b")))
	for path, want := range map[string]Format{
		"renamed.txt": Dotenv,
		"a.yaml":      Other,
		"b":           Other,
		"c.env.sops":  Other,
		"d.bin":       Other,
	} {
		if got := Detect(r.ReadFile(path)); got != want {
			t.Errorf("Detect(%s) = %q, want %q", path, got, want)
		}
	}
}

func TestDetect_R9_PlainFiles(t *testing.T) {
	for name, data := range map[string]string{
		"empty":                "",
		"dotenv":               "A=1\nB=2\n",
		"yaml mentioning sops": "sops:\n  note: plain\n",
		"json mentioning sops": `{"sops": {}}`,
		"ini mentioning sops":  "[sops]\nk = v\n",
		"dotenv sops_mac":      "sops_mac=plain\n",
		"ENC alone":            "A=ENC[AES256_GCM,data:x]\n",
		"binary":               "\x00\x01\x02ENC[AES256_GCM",
	} {
		if got := Detect([]byte(data)); got != NotSOPS {
			t.Errorf("%s: Detect = %q, want not SOPS", name, got)
		}
	}
}
