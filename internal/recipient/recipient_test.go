package recipient

import (
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

func TestParse_F29_Kinds(t *testing.T) {
	_, pq := testkit.NewAgeKey(t, true)
	_, classic := testkit.NewAgeKey(t, false)
	for _, c := range []struct {
		s    string
		want Kind
	}{{pq, PostQuantum}, {classic, Classic}} {
		got, err := Parse(c.s)
		if err != nil || got != c.want {
			t.Errorf("Parse(%.20s...) = %v, %v; want %v", c.s, got, err, c.want)
		}
	}
	if len(pq) < 1900 || len(pq) > MaxLen {
		t.Errorf("post-quantum recipient is %d characters; F29 expects about 1,960", len(pq))
	}
}

func TestParse_F29_Refused(t *testing.T) {
	_, classic := testkit.NewAgeKey(t, false)
	_, pq := testkit.NewAgeKey(t, true)
	_, sshPub := testkit.NewSigningKey(t)
	for name, s := range map[string]string{
		"empty":            "",
		"plugin":           "age1yubikey1qwt50d05nh5vutpdzmlg5wn80xq5negm4uj9ghv0snvdd3yysf5yw3rhl3t",
		"ssh key":          sshPub,
		"bad checksum":     classic[:len(classic)-1] + flip(classic[len(classic)-1]),
		"truncated":        classic[:len(classic)-5],
		"upper case":       strings.ToUpper(classic),
		"leading space":    " " + classic,
		"trailing newline": classic + "\n",
		"pq bad checksum":  pq[:len(pq)-1] + flip(pq[len(pq)-1]),
		"too long":         "age1pq1" + strings.Repeat("q", MaxLen),
		"other hrp":        "age2" + classic[4:],
	} {
		if k, err := Parse(s); err == nil {
			t.Errorf("%s: Parse accepted it as %v", name, k)
		}
	}
}

// flip returns a different Bech32 character.
func flip(c byte) string {
	if c == 'q' {
		return "p"
	}
	return "q"
}
