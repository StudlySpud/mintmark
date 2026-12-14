package mint

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/recipient"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// metaKeys returns the sops_ keys of a dotenv file in order, list indexes kept.
func metaKeys(file []byte) []string {
	var keys []string
	for _, l := range strings.Split(string(file), "\n") {
		if k, _, ok := strings.Cut(l, "="); ok && strings.HasPrefix(k, "sops_") {
			keys = append(keys, k)
		}
	}
	return keys
}

func metaValue(file []byte, key string) string {
	for _, l := range strings.Split(string(file), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && k == key {
			return v
		}
	}
	return ""
}

// TestMint_N12_SopsCompatibility: US1 scenario 5. A minted file decrypts with the pinned sops
// command line, with every recipient's key, to exactly the secret, and carries the same sops_
// metadata keys, in the same order, as sops encrypt --input-type dotenv writes.
func TestMint_N12_SopsCompatibility(t *testing.T) {
	testkit.RequireTools(t)
	k1, r1 := testkit.NewAgeKey(t, true)
	k2, r2 := testkit.NewAgeKey(t, true)
	value := testkit.Canary("compat")
	file, err := Encrypt("MYAPP_COMPAT", value, []string{r1, r2})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{k1, k2} {
		vals := testkit.DecryptValues(t, file, k)
		if len(vals) != 1 || vals["MYAPP_COMPAT"] != value {
			t.Fatal("the file does not decrypt to exactly the secret with every key")
		}
	}
	if strings.Contains(string(file), value) {
		t.Fatal("the value is in the file in plain text")
	}
	repo := testkit.NewRepo(t)
	repo.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/`, Age: []string{r1, r2}})
	testkit.Encrypt(t, repo, "hosts/x/MYAPP_COMPAT.env.sops", "MYAPP_COMPAT", value)
	ref := repo.ReadFile("hosts/x/MYAPP_COMPAT.env.sops")
	if got, want := metaKeys(file), metaKeys(ref); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("sops_ metadata keys differ from the sops command line's:\n got %v\nwant %v", got, want)
	}
	if got, want := metaValue(file, "sops_version"), metaValue(ref, "sops_version"); got != want {
		t.Errorf("sops_version %s, the pinned sops writes %s", got, want)
	}
	if _, err := sopsfile.Parse("hosts/x/MYAPP_COMPAT.env.sops", file); err != nil {
		t.Errorf("the verifier's parser refuses the file: %v", err)
	}
}

// TestMint_N12_SopsVersion: the version the minter writes is the SOPS module it is built with.
func TestMint_N12_SopsVersion(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^\s*github\.com/getsops/sops/v3 v` + regexp.QuoteMeta(SopsVersion) + `$`).Match(mod) {
		t.Fatalf("SopsVersion %s is not go.mod's getsops/sops/v3 version", SopsVersion)
	}
}

// loaded is trust for one host, inline or from a .sops.yaml rule.
func loaded(t *testing.T, sopsYAML string, h policy.Host, allowClassic bool) *policy.Loaded {
	t.Helper()
	rules, err := sopsrules.Load([]byte(sopsYAML))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rules.Close() })
	return &policy.Loaded{Policy: &policy.Policy{Hosts: []policy.Host{h}, AllowClassic: allowClassic,
		PathTemplate: "hosts/{host}/secrets/{service}/{name}.env.sops"}, Rules: rules}
}

// TestMint_N12_PostQuantum: post-quantum recipients are used as such; a classic recipient is
// refused unless the policy allows classic keys (F29, F66), even when it reaches the minter.
func TestMint_N12_PostQuantum(t *testing.T) {
	_, pq := testkit.NewAgeKey(t, true)
	_, classic := testkit.NewAgeKey(t, false)
	l := loaded(t, "creation_rules:\n  - path_regex: '^hosts/'\n    age: '"+pq+","+classic+"'\n", policy.Host{Name: "app-host-01", SopsConfig: true}, false)
	path := "hosts/app-host-01/secrets/myapp/MYAPP_X.env.sops"
	if _, err := Recipients(l, "app-host-01", path); err == nil || !strings.Contains(err.Error(), "classic") {
		t.Fatalf("a classic recipient was accepted without allow_classic_recipients: %v", err)
	}
	l.Policy.AllowClassic = true
	rs, err := Recipients(l, "app-host-01", path)
	if err != nil || len(rs) != 2 {
		t.Fatalf("with allow_classic_recipients: %v, %v", rs, err)
	}
	file, err := Encrypt("MYAPP_X", testkit.Canary("pq"), []string{pq})
	if err != nil {
		t.Fatal(err)
	}
	p, err := sopsfile.Parse(path, file)
	if err != nil || len(p.Recipients) != 1 || p.Recipients[0].Kind != recipient.PostQuantum {
		t.Fatalf("the file's recipient is not post-quantum: %v", err)
	}
	inline := loaded(t, "creation_rules:\n  - age: '"+pq+"'\n", policy.Host{Name: "lab-host", Inline: []policy.Recipient{{Value: classic}}}, false)
	if _, err := Recipients(inline, "lab-host", path); err == nil {
		t.Fatal("an inline classic recipient was accepted")
	}
	if _, err := Recipients(inline, "app-host-09", path); err == nil {
		t.Fatal("a host not in the policy got recipients")
	}
}

// TestMint_F5_PartialEncryptionRulesIgnored: a .sops.yaml rule's partial-encryption settings
// never leave a minted value unencrypted: the minter takes only the rule's recipients.
func TestMint_F5_PartialEncryptionRulesIgnored(t *testing.T) {
	_, pq := testkit.NewAgeKey(t, true)
	for _, extra := range []string{"unencrypted_suffix: _KEY", "encrypted_regex: '^NOTHING$'", "unencrypted_regex: '.*'", "encrypted_suffix: _NOTHING"} {
		l := loaded(t, "creation_rules:\n  - path_regex: '^hosts/'\n    age: '"+pq+"'\n    "+extra+"\n",
			policy.Host{Name: "app-host-01", SopsConfig: true}, false)
		path := "hosts/app-host-01/secrets/myapp/MYAPP_API_KEY.env.sops"
		rs, err := Recipients(l, "app-host-01", path)
		if err != nil {
			t.Fatalf("%s: %v", extra, err)
		}
		value := testkit.Canary("partial")
		file, err := Encrypt("MYAPP_API_KEY", value, rs)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(file), value) || !strings.Contains(string(file), "MYAPP_API_KEY=ENC[AES256_GCM,") {
			t.Errorf("%s: the value is not encrypted (F5)", extra)
		}
		if metaValue(file, "sops_unencrypted_suffix") != "_unencrypted" || len(metaKeys(file)) != len(metaKeys(mustEncrypt(t, pq))) {
			t.Errorf("%s: the rule's setting reached the file's metadata", extra)
		}
		if _, err := sopsfile.Parse(path, file); err != nil {
			t.Errorf("%s: %v", extra, err)
		}
	}
}

func mustEncrypt(t *testing.T, r string) []byte {
	t.Helper()
	f, err := Encrypt("MYAPP_REF", testkit.Canary("ref"), []string{r})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
