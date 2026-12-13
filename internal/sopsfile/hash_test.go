package sopsfile

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// shellHash runs the F16 command a reader would type.
func shellHash(t *testing.T, file string) string {
	t.Helper()
	out, err := exec.Command("sh", "-c",
		`grep -vE '^sops_age__list_[0-9]+__map_(recipient|enc)=' "$1" | sha256sum`, "sh", file).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(out))[0]
}

func TestContentHash_SC002_MatchesF16Command(t *testing.T) {
	for _, pq := range []bool{false, true} {
		r := testkit.NewRepo(t)
		var rcpts []string
		for range 3 {
			_, rc := testkit.NewAgeKey(t, pq)
			rcpts = append(rcpts, rc)
		}
		r.WriteSopsYAML(testkit.Rule{PathRegex: `.*`, Age: rcpts})
		testkit.Encrypt(t, r, testPath, "MYAPP_JWT_SECRET", testkit.Canary("jwt"))
		got, err := ContentHash(testPath, r.ReadFile(testPath))
		if err != nil {
			t.Fatal(err)
		}
		if want := shellHash(t, r.Path(testPath)); got != want {
			t.Errorf("pq=%v: ContentHash %s, F16 command %s", pq, got, want)
		}
	}
}

func TestContentHash_SC003_F65_SurvivesRekey(t *testing.T) {
	r := testkit.NewRepo(t)
	k1, r1 := testkit.NewAgeKey(t, true)
	_, r2 := testkit.NewAgeKey(t, true)
	_, r3 := testkit.NewAgeKey(t, false)
	r.WriteSopsYAML(testkit.Rule{PathRegex: `.*`, Age: []string{r1, r2}})
	testkit.Encrypt(t, r, testPath, "MYAPP_JWT_SECRET", testkit.Canary("jwt"))
	before, err := Parse(testPath, r.ReadFile(testPath))
	if err != nil {
		t.Fatal(err)
	}
	// Add one recipient and drop another.
	r.WriteSopsYAML(testkit.Rule{PathRegex: `.*`, Age: []string{r1, r3}})
	testkit.Rekey(t, r, testPath, k1)
	after, err := Parse(testPath, r.ReadFile(testPath))
	if err != nil {
		t.Fatal(err)
	}
	if after.ContentHash != before.ContentHash {
		t.Error("re-keying changed the content hash")
	}
	if after.RecipientLinesHash == before.RecipientLinesHash ||
		strings.Join(after.RecipientSet, ",") == strings.Join(before.RecipientSet, ",") {
		t.Error("re-keying should change the recipients")
	}
}

func TestContentHash_F12_BindsEveryContentLine(t *testing.T) {
	data := newFile(t, 1)
	base, err := ContentHash(testPath, data)
	if err != nil {
		t.Fatal(err)
	}
	enc := value(data, "MYAPP_JWT_SECRET")
	i := strings.Index(enc, "data:") + len("data:")
	c := "A"
	if enc[i] == 'A' {
		c = "B"
	}
	flipped := enc[:i] + c + enc[i+1:]
	for name, changed := range map[string][]byte{
		"value":                   setValue(data, "MYAPP_JWT_SECRET", flipped),
		"sops_mac":                setValue(data, "sops_mac", value(newFile(t, 1), "sops_mac")),
		"sops_lastmodified":       setValue(data, "sops_lastmodified", "2020-01-01T00:00:00Z"),
		"sops_version":            setValue(data, "sops_version", "3.13.4"),
		"sops_unencrypted_suffix": replaceKey(data, "sops_unencrypted_suffix"),
	} {
		got, err := ContentHash(testPath, changed)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got == base {
			t.Errorf("changing %s left the content hash unchanged", name)
		}
	}
}
