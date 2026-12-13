package sshsig

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

func TestParseAllowedSigners_R5_Accepts(t *testing.T) {
	_, pub1 := testkit.NewSigningKey(t)
	_, pub2 := testkit.NewSigningKey(t)
	data := strings.Join([]string{
		"# minters",
		"",
		"mint-01 " + pub1,
		`mint-02,mint-old namespaces="mintmark/v1,other" ` + pub2 + " a comment",
		`mint-03 valid-after="20260101Z",valid-before="20270101120000Z" ` + pub1,
		`mint-04 valid-after="202601011230Z"` + "\t" + pub2,
		"",
	}, "\n")
	s, err := ParseAllowedSigners([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(s) != 4 {
		t.Fatalf("got %d entries", len(s))
	}
	if s[0].Line != 3 || s[0].Namespaces != nil || !s[0].HasPrincipal("mint-01") {
		t.Errorf("entry 1: %+v", s[0])
	}
	if strings.Join(s[1].Principals, ",") != "mint-02,mint-old" ||
		strings.Join(s[1].Namespaces, ",") != "mintmark/v1,other" || !s[1].PermitsNamespace("mintmark/v1") {
		t.Errorf("entry 2: %+v", s[1])
	}
	if !s[2].ValidAfter.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) ||
		!s[2].ValidBefore.Equal(time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("entry 3 validity: %v %v", s[2].ValidAfter, s[2].ValidBefore)
	}
	if !s[3].ValidAfter.Equal(time.Date(2026, 1, 1, 12, 30, 0, 0, time.UTC)) {
		t.Errorf("entry 4 validity: %v", s[3].ValidAfter)
	}
}

func TestParseAllowedSigners_R5_Refuses(t *testing.T) {
	_, pub := testkit.NewSigningKey(t)
	b64 := strings.Fields(pub)[1]
	for name, c := range map[string]struct{ line, msg string }{
		"cert-authority":     {"mint-01 cert-authority " + pub, "cert-authority"},
		"unknown option":     {"mint-01 no-touch-required " + pub, "unknown option"},
		"repeated option":    {`mint-01 namespaces="a",namespaces="b" ` + pub, "twice"},
		"wildcard principal": {"mint-* " + pub, "pattern"},
		"negated principal":  {"!mint-01 " + pub, "pattern"},
		"quoted principal":   {`"mint 01" ` + pub, "quoted"},
		"empty principal":    {"mint-01,, " + pub, "empty"},
		"wildcard namespace": {`mint-01 namespaces="mintmark/*" ` + pub, "pattern"},
		"unquoted namespace": {"mint-01 namespaces=mintmark/v1 " + pub, "double quotes"},
		"rsa key":            {"mint-01 ssh-rsa " + b64, "not supported"},
		"ecdsa key":          {"mint-01 ecdsa-sha2-nistp256 " + b64, "not supported"},
		"type mismatch":      {"mint-01 ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAABAQC7", "not a valid"},
		"bad base64":         {"mint-01 ssh-ed25519 !!!", "base64"},
		"missing key":        {"mint-01 ssh-ed25519", "expected"},
		"principal only":     {"mint-01", "expected"},
		"local time":         {`mint-01 valid-after="20260101" ` + pub, "must end in Z"},
		"unquoted time":      {"mint-01 valid-after=20260101Z " + pub, "double quotes"},
		"bad time":           {`mint-01 valid-after="2026010Z" ` + pub, "YYYYMMDD"},
		"impossible date":    {`mint-01 valid-after="20260230Z" ` + pub, "valid date"},
		"before not after":   {`mint-01 valid-after="20260101Z",valid-before="20260101Z" ` + pub, "not after"},
		"leading space":      {" mint-01 " + pub, "whitespace"},
		"carriage return":    {"mint-01 " + pub + "\r", "carriage return"},
		"unterminated quote": {`mint-01 namespaces="mintmark/v1 ` + pub, "quote"},
	} {
		data := "# header\n" + c.line + "\n"
		_, err := ParseAllowedSigners([]byte(data))
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Errorf("%s: accepted, or %v", name, err)
			continue
		}
		if pe.Line != 2 || !strings.Contains(pe.Msg, c.msg) {
			t.Errorf("%s: got line %d %q, want line 2 containing %q", name, pe.Line, pe.Msg, c.msg)
		}
	}
	if _, err := ParseAllowedSigners(make([]byte, MaxAllowedSignersSize+1)); err == nil {
		t.Error("accepted a file over 1 MiB")
	}
}

// TestParseOperatorSigners_NamesItsFile: SC-007. A bad line in an operator signers file is
// reported as that file's, not as allowed_signers'.
func TestParseOperatorSigners_NamesItsFile(t *testing.T) {
	_, err := ParseOperatorSigners([]byte("alice not-a-key\n"))
	if err == nil || !strings.HasPrefix(err.Error(), "operator_signers line 1:") {
		t.Errorf("error = %v, want it to name operator_signers line 1", err)
	}
	_, err = ParseAllowedSigners([]byte("mint-01 not-a-key\n"))
	if err == nil || !strings.HasPrefix(err.Error(), "allowed_signers line 1:") {
		t.Errorf("error = %v, want it to name allowed_signers line 1", err)
	}
}
