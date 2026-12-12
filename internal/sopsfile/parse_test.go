package sopsfile

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

const testPath = "hosts/app-host-01/secrets/myapp/MYAPP_JWT_SECRET.env.sops"

// newFile encrypts a dotenv secret file with the pinned sops to n classic recipients and
// returns its bytes.
func newFile(t *testing.T, n int, lines ...string) []byte {
	t.Helper()
	r := testkit.NewRepo(t)
	var rcpts []string
	for range n {
		_, rc := testkit.NewAgeKey(t, false)
		rcpts = append(rcpts, rc)
	}
	r.WriteSopsYAML(testkit.Rule{PathRegex: `.*`, Age: rcpts})
	if len(lines) == 0 {
		lines = []string{"MYAPP_JWT_SECRET=" + testkit.Canary("jwt")}
	}
	testkit.EncryptLines(t, r, testPath, lines...)
	return r.ReadFile(testPath)
}

// edit applies fn to each line (without its LF) and rejoins them.
func edit(data []byte, fn func(i int, line string) []string) []byte {
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	var out []string
	for i, l := range lines {
		out = append(out, fn(i, l)...)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// replaceKey replaces the line whose key is key with repl lines (none deletes it).
func replaceKey(data []byte, key string, repl ...string) []byte {
	return edit(data, func(_ int, l string) []string {
		if k, _, _ := strings.Cut(l, "="); k == key {
			return repl
		}
		return []string{l}
	})
}

// setValue sets the value of key.
func setValue(data []byte, key, value string) []byte {
	return replaceKey(data, key, key+"="+value)
}

// appendLines adds lines at the end of the file.
func appendLines(data []byte, lines ...string) []byte {
	return append(append([]byte{}, data...), []byte(strings.Join(lines, "\n")+"\n")...)
}

func value(data []byte, key string) string {
	for _, l := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && k == key {
			return v
		}
	}
	return ""
}

func TestParse_F65_ValidFile(t *testing.T) {
	data := newFile(t, 2)
	f, err := Parse(testPath, data)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := f.ContentHash, testkit.ContentHash(data); got != want {
		t.Errorf("ContentHash = %s, F16 definition gives %s", got, want)
	}
	if len(f.Variables) != 1 || f.Variables[0] != "MYAPP_JWT_SECRET" {
		t.Errorf("Variables = %v", f.Variables)
	}
	if len(f.Recipients) != 2 || len(f.RecipientSet) != 2 || f.RecipientSet[0] > f.RecipientSet[1] {
		t.Errorf("Recipients = %d, RecipientSet = %v", len(f.Recipients), f.RecipientSet)
	}
	if len(f.ContentLines) != strings.Count(string(data), "\n")-4 {
		t.Errorf("ContentLines has %d lines", len(f.ContentLines))
	}
}

func TestParse_FR004_FR007_Rejects(t *testing.T) {
	data := newFile(t, 1)
	two := newFile(t, 2)
	encOK := value(data, "MYAPP_JWT_SECRET")
	rcpt0 := value(data, "sops_age__list_0__map_recipient")
	enc0 := value(data, "sops_age__list_0__map_enc")
	b64iv := "iv:" + strings.Repeat("A", 43) + "="

	cases := []struct {
		name  string
		data  []byte
		check string
		msg   string
	}{
		{"empty file", nil, CheckParse, "empty"},
		{"over 1 MiB", appendLines(data, "PAD="+strings.Repeat("A", 60000), strings.Repeat("B=x\n", 1<<18)), CheckParse, "1 MiB"},
		{"line over 64 KiB", appendLines(data, "PAD="+strings.Repeat("A", MaxLineLength)), CheckParse, "64 KiB"},
		{"CR", []byte(strings.Replace(string(data), "\n", "\r\n", 1)), CheckLineEndings, "carriage return"},
		{"lone CR", []byte(strings.Replace(string(data), "=", "=\r", 1)), CheckLineEndings, "carriage return"},
		{"no final LF", data[:len(data)-1], CheckLineEndings, "LF"},
		{"empty line", edit(data, func(i int, l string) []string {
			if i == 0 {
				return []string{l, ""}
			}
			return []string{l}
		}), CheckParse, "empty line"},
		{"comment line", appendLines(data, "# a comment"), CheckParse, "comment"},
		{"no equals sign", appendLines(data, "JUSTTEXT"), CheckParse, "KEY=VALUE"},
		{"empty key", appendLines(data, "="+encOK), CheckParse, "KEY=VALUE"},
		{"key starts with digit", appendLines(data, "1BAD="+encOK), CheckParse, "variable name"},
		{"key with dash", appendLines(data, "BAD-KEY="+encOK), CheckParse, "variable name"},
		{"key with space", appendLines(data, "BAD KEY="+encOK), CheckParse, "variable name"},
		{"duplicate key", appendLines(data, "MYAPP_JWT_SECRET="+encOK), CheckParse, "repeats"},
		{"duplicate metadata", appendLines(data, "sops_version=3.13.3"), CheckParse, "repeats"},
		{"unknown sops key", appendLines(data, "sops_frobnicate=1"), CheckParse, "unknown SOPS metadata key sops_frobnicate"},
		{"recipient index leading zero", appendLines(data, "sops_age__list_01__map_recipient="+rcpt0), CheckParse, "unknown SOPS metadata key"},
		{"recipient unknown field", appendLines(data, "sops_age__list_0__map_other=x"), CheckParse, "unknown SOPS metadata key"},
		{"missing sops_mac", replaceKey(data, "sops_mac"), CheckParse, "missing SOPS metadata key sops_mac"},
		{"missing sops_version", replaceKey(data, "sops_version"), CheckParse, "missing SOPS metadata key sops_version"},
		{"missing sops_lastmodified", replaceKey(data, "sops_lastmodified"), CheckParse, "missing SOPS metadata key sops_lastmodified"},
		{"unencrypted value", setValue(data, "MYAPP_JWT_SECRET", "plaintext"), CheckParse, "not a SOPS-encrypted string"},
		{"unencrypted suffix key", appendLines(data, "NOTE_unencrypted=hello"), CheckParse, "not a SOPS-encrypted string"},
		{"wrong type", setValue(data, "MYAPP_JWT_SECRET", strings.Replace(encOK, "type:str", "type:int", 1)), CheckParse, "not a SOPS-encrypted string"},
		{"other cipher", setValue(data, "MYAPP_JWT_SECRET", strings.Replace(encOK, "AES256_GCM", "AES128_GCM", 1)), CheckParse, "not a SOPS-encrypted string"},
		{"bad base64", setValue(data, "MYAPP_JWT_SECRET", strings.Replace(encOK, "data:", "data:!", 1)), CheckParse, "not a SOPS-encrypted string"},
		{"short iv", setValue(data, "MYAPP_JWT_SECRET", "ENC[AES256_GCM,data:AAAA,iv:AAAA,tag:"+strings.Repeat("A", 22)+"==,type:str]"), CheckParse, "not a SOPS-encrypted string"},
		{"short tag", setValue(data, "MYAPP_JWT_SECRET", "ENC[AES256_GCM,data:AAAA,"+b64iv+",tag:AAAA,type:str]"), CheckParse, "not a SOPS-encrypted string"},
		{"trailing text", setValue(data, "MYAPP_JWT_SECRET", encOK+" "), CheckParse, "not a SOPS-encrypted string"},
		{"malformed sops_mac", setValue(data, "sops_mac", "deadbeef"), CheckParse, "sops_mac"},
		{"bad sops_version", setValue(data, "sops_version", "3.13"), CheckParse, "sops_version"},
		{"bad sops_lastmodified", setValue(data, "sops_lastmodified", "2026-12-12 23:43:26"), CheckParse, "sops_lastmodified"},
		{"non-UTC sops_lastmodified", setValue(data, "sops_lastmodified", "2026-12-12T23:43:26+01:00"), CheckParse, "sops_lastmodified"},
		{"impossible sops_lastmodified", setValue(data, "sops_lastmodified", "2026-02-30T23:43:26Z"), CheckParse, "sops_lastmodified"},
		{"other unencrypted suffix", setValue(data, "sops_unencrypted_suffix", "_plain"), CheckParse, "sops_unencrypted_suffix"},
		{"no variables", replaceKey(data, "MYAPP_JWT_SECRET"), CheckParse, "no variables"},
		{"no recipients", replaceKey(replaceKey(data, "sops_age__list_0__map_recipient"), "sops_age__list_0__map_enc"), CheckParse, "no age recipients"},
		{"missing enc", replaceKey(data, "sops_age__list_0__map_enc"), CheckParse, "sops_age__list_0__map_enc is missing"},
		{"missing recipient", replaceKey(data, "sops_age__list_0__map_recipient"), CheckParse, "sops_age__list_0__map_recipient is missing"},
		{"numbering gap", replaceKey(replaceKey(data,
			"sops_age__list_0__map_recipient", "sops_age__list_1__map_recipient="+rcpt0),
			"sops_age__list_0__map_enc", "sops_age__list_1__map_enc="+enc0), CheckParse, "recipient 0 is missing"},
		{"65 recipients", appendLines(data, "sops_age__list_64__map_recipient="+rcpt0, "sops_age__list_64__map_enc="+enc0), CheckParse, "more than 64"},
		{"huge index", appendLines(data, "sops_age__list_99999999999999999999__map_recipient="+rcpt0), CheckParse, "more than 64"},
		{"duplicate recipient", setValue(two, "sops_age__list_1__map_recipient", value(two, "sops_age__list_0__map_recipient")), CheckParse, "recipient 1 repeats recipient 0"},
		{"malformed recipient", setValue(data, "sops_age__list_0__map_recipient", rcpt0[:len(rcpt0)-2]), CheckParse, "recipient 0"},
		{"ssh recipient", setValue(data, "sops_age__list_0__map_recipient", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM1WpnEswJLPzvXJDiswowy48U+G+G1kmgwUE2eaRHZG"), CheckParse, "recipient 0"},
		{"malformed enc", setValue(data, "sops_age__list_0__map_enc", "not armor"), CheckParse, "not an armored age file"},
		{"enc with real newline escape missing", setValue(data, "sops_age__list_0__map_enc", strings.ReplaceAll(enc0, `\n`, " ")), CheckParse, "not an armored age file"},
	}
	for key, msg := range refusedMeta {
		cases = append(cases, struct {
			name  string
			data  []byte
			check string
			msg   string
		}{"refused " + key, appendLines(data, key+"=x"), CheckParse, msg})
	}
	for _, r := range refusedMetaPrefix {
		key := r.prefix + "list_0__map_fp"
		cases = append(cases, struct {
			name  string
			data  []byte
			check string
			msg   string
		}{"refused " + key, appendLines(data, key+"=x"), CheckParse, r.msg})
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(testPath, c.data)
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("Parse accepted it, or returned %v", err)
			}
			if e.Check != c.check || !strings.Contains(e.Msg, c.msg) {
				t.Errorf("got %s %q; want %s containing %q", e.Check, e.Msg, c.check, c.msg)
			}
			if !strings.HasPrefix(e.Error(), testPath+":") {
				t.Errorf("error does not name the file: %q", e.Error())
			}
			assertNoValues(t, c.data, e.Error())
		})
	}
}

// assertNoValues fails if msg contains any value from the file: errors name keys and line
// numbers, never values (N2).
func assertNoValues(t *testing.T, data []byte, msg string) {
	t.Helper()
	for _, l := range strings.Split(string(data), "\n") {
		_, v, _ := strings.Cut(l, "=")
		if len(v) >= 20 && strings.Contains(msg, v) {
			t.Errorf("error message contains a value: %q", msg)
		}
	}
}

func TestParse_ErrorLineNumbers(t *testing.T) {
	data := newFile(t, 1)
	n := strings.Count(string(data), "\n")
	_, err := Parse(testPath, appendLines(data, "sops_frobnicate=1"))
	if want := fmt.Sprintf("%s:%d: ", testPath, n+1); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("got %v, want prefix %q", err, want)
	}
}

// Checks run in the contract's order: an early-stage failure wins over a later one.
func TestParse_CheckOrder(t *testing.T) {
	data := newFile(t, 1)
	bad := appendLines(setValue(data, "MYAPP_JWT_SECRET", "plaintext"), "sops_frobnicate=1", "")
	if _, err := Parse(testPath, bad); err == nil || !strings.Contains(err.Error(), "empty line") {
		t.Errorf("syntax should be reported before keys and values: %v", err)
	}
	bad = appendLines(setValue(data, "MYAPP_JWT_SECRET", "plaintext"), "sops_frobnicate=1")
	if _, err := Parse(testPath, bad); err == nil || !strings.Contains(err.Error(), "unknown SOPS") {
		t.Errorf("keys should be reported before values: %v", err)
	}
}
