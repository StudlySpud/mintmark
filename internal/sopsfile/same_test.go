package sopsfile_test

import (
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestSameExceptRecipients_R10: a re-key by the pinned sops changes only the recipients; any
// other change, a different file or a dotenv file is not "the same".
func TestSameExceptRecipients_R10(t *testing.T) {
	for _, format := range []string{"yaml", "json"} {
		t.Run(format, func(t *testing.T) {
			r := testkit.NewRepo(t)
			key, a := testkit.NewAgeKey(t, true)
			_, b := testkit.NewAgeKey(t, true)
			r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{a}})
			p := "hosts/h/config." + format
			body := map[string]string{"yaml": "password: " + testkit.Canary("p") + "\n", "json": `{"password": "` + testkit.Canary("p") + `"}` + "\n"}[format]
			testkit.EncryptAs(t, r, p, format, []byte(body))
			before := r.ReadFile(p)
			r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{a, b}})
			testkit.Rekey(t, r, p, key)
			after := r.ReadFile(p)
			if string(before) == string(after) {
				t.Fatal("re-key changed nothing")
			}
			if !sopsfile.SameExceptRecipients(p, before, after) {
				t.Error("a re-keyed file is not recognised as the same")
			}
			testkit.EncryptAs(t, r, p, format, []byte(body))
			if sopsfile.SameExceptRecipients(p, before, r.ReadFile(p)) {
				t.Error("a file encrypted again is recognised as the same")
			}
			tampered := strings.Replace(string(after), "ENC[AES256_GCM,data:", "ENC[AES256_GCM,data:A", 1)
			if sopsfile.SameExceptRecipients(p, before, []byte(tampered)) {
				t.Error("a changed value is recognised as the same")
			}
		})
	}
	if sopsfile.SameExceptRecipients("a.env.sops", []byte("x"), []byte("x")) {
		t.Error("dotenv files are never compared this way")
	}
}
