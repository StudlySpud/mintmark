package sopsfile

import (
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestMetadataKeys_FR007 encrypts with the pinned sops under each supported rule shape and fails
// if sops writes a sops_ key outside the classes of research R3. A sops upgrade that adds a key
// fails here, as the N10 runbook expects.
func TestMetadataKeys_FR007(t *testing.T) {
	shapes := map[string][]string{
		"plain age":                 nil,
		"unencrypted_suffix":        {"unencrypted_suffix: _plain"},
		"encrypted_suffix":          {"encrypted_suffix: _secret"},
		"unencrypted_regex":         {"unencrypted_regex: ^PUBLIC_"},
		"encrypted_regex":           {"encrypted_regex: ^MYAPP_"},
		"unencrypted_comment_regex": {"unencrypted_comment_regex: plain"},
		"encrypted_comment_regex":   {"encrypted_comment_regex: secret"},
		"mac_only_encrypted":        {"mac_only_encrypted: true"},
	}
	for name, extra := range shapes {
		t.Run(name, func(t *testing.T) {
			r := testkit.NewRepo(t)
			_, rc := testkit.NewAgeKey(t, true)
			r.WriteSopsYAML(testkit.Rule{PathRegex: `.*`, Age: []string{rc}, Extra: extra})
			testkit.Encrypt(t, r, testPath, "MYAPP_JWT_SECRET", testkit.Canary("jwt"))
			for _, l := range strings.Split(strings.TrimSpace(string(r.ReadFile(testPath))), "\n") {
				k, _, _ := strings.Cut(l, "=")
				if !strings.HasPrefix(k, "sops_") {
					continue
				}
				if class, _ := metaClass(k); class == metaUnknown {
					t.Errorf("sops %s wrote metadata key %s, which research R3 does not classify", testkit.SopsVersion, k)
				}
			}
		})
	}
}
