package runbook

import (
	"os"
	"strings"
	"testing"
)

// Every runbook a message can name is a "## " heading of the guide.
func TestAllAreHeadings(t *testing.T) {
	guide, err := os.ReadFile("../../" + Guide)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range All {
		if !strings.Contains(string(guide), "\n## "+h+"\n") {
			t.Errorf("%q is not a heading of %s", h, Guide)
		}
	}
}

func TestSee(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{
		{[]string{"A"}, `Runbook: docs/operator-guide.md, "A".`},
		{[]string{"A", "B"}, `Runbooks: docs/operator-guide.md, "A" and "B".`},
		{[]string{"A", "B", "C"}, `Runbooks: docs/operator-guide.md, "A", "B" and "C".`},
	} {
		if got := See(c.in...); got != c.want {
			t.Errorf("See(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
