package envsafe

import "testing"

// TestCheck: every value compose-go's dotenv parser was measured to change is refused, and the
// ones it was measured to pass unchanged are allowed (final M6 review J1).
func TestCheck(t *testing.T) {
	refused := []string{"a$$b", "$$argon2id$$v=19", "a${X}b", "a${", "$a'b", "a'$b", `a$\'b`, `a$b\`, " $a", "$a ", "$a #b",
		`$a\nb`, "'$argon2id$v=19'", "'quoted'", `"dq"`, "'ab'c", "'", `"a`,
		" lead", "trail ", "\tlead", "a\tb\t", "x ", " lead", "a #c", "a #", "a\t#c", `a\nb`}
	allowed := []string{"$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA+/x", "$2b$12$abcdefghijklmnop", "a$b", "$x", "a$", "$",
		"a$ b", "a$#c", `a$"b`, `a\$b`, `a$\b`, "$(id)", "a$`b", `trail\`, "plain", `a"b`, "a'b", "a'b'", `a\b`, "a#c", "#start", "a=b", "a`b", "`bt`",
		"a!b", "a b", "a\tb", "é", "a;b", "a|b", "{x}", "a%b", "a~b", "", "QmFzZTY0+/==", "deadbeef"}
	for _, v := range refused {
		if Check([]byte(v)) == "" {
			t.Errorf("%q allowed, want refused", v)
		}
	}
	for _, v := range allowed {
		if why := Check([]byte(v)); why != "" {
			t.Errorf("%q refused (%s), want allowed", v, why)
		}
	}
}

// TestAppendLine: only a value with a $ is quoted; every other line is written as sops prints it.
// The quoted forms were measured with Docker Compose 2.40.3: each reaches the container unchanged.
func TestAppendLine(t *testing.T) {
	for line, want := range map[string]string{
		"H=$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA": "H='$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA'\n",
		`H=a\$"b`:        `H='a\$"b'` + "\n",
		"H=plain":        "H=plain\n",
		"H=":             "H=\n",
		"H=a'b=c #":      "H=a'b=c #\n",
		"H=QmFzZTY0+/==": "H=QmFzZTY0+/==\n",
	} {
		if got := string(AppendLine([]byte("A=1\n"), []byte(line))); got != "A=1\n"+want {
			t.Errorf("AppendLine(%q) = %q, want %q after the first line", line, got, want)
		}
	}
}

func TestLines(t *testing.T) {
	if u := Lines([]byte("# c\n\nA=ok\nB=p$ss\nC=' x'\n")); u != nil && u.Name == "B" {
		t.Errorf("Lines = %+v, want p$ss accepted", u)
	}
	if u := Lines([]byte("# c\n\nA=ok\nB=p$$ss\nC=' x'\n")); u == nil || u.Name != "B" {
		t.Errorf("Lines = %+v, want B", u)
	}
	if u := Lines([]byte("A=ok\nB=fine\n")); u != nil {
		t.Errorf("Lines = %+v, want nil", u)
	}
}
