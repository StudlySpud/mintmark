package envsafe

import "testing"

// TestCheck: every value compose-go's dotenv parser was measured to change is refused, and the
// ones it was measured to pass unchanged are allowed (final M6 review J1).
func TestCheck(t *testing.T) {
	refused := []string{"a$b", "$x", "a$", "a${X}b", "'quoted'", `"dq"`, "'ab'c", "'", `"a`,
		" lead", "trail ", "\tlead", "a\tb\t", "x ", " lead", "a #c", "a #", "a\t#c", `a\nb`}
	allowed := []string{"plain", `a"b`, "a'b", "a'b'", `a\b`, "a#c", "#start", "a=b", "a`b", "`bt`",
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

func TestLines(t *testing.T) {
	if u := Lines([]byte("# c\n\nA=ok\nB=p$ss\nC=' x'\n")); u == nil || u.Name != "B" {
		t.Errorf("Lines = %+v, want B", u)
	}
	if u := Lines([]byte("A=ok\nB=fine\n")); u != nil {
		t.Errorf("Lines = %+v, want nil", u)
	}
}
