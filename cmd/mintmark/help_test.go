package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestHelp_F80_NamesRunbook: US7 scenario 4. Each operator command's --help names its runbook,
// and every runbook it names is a heading of docs/operator-guide.md.
func TestHelp_F80_NamesRunbook(t *testing.T) {
	guide, err := os.ReadFile("../../docs/operator-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	headings := map[string]bool{}
	for _, l := range strings.Split(string(guide), "\n") {
		if h, ok := strings.CutPrefix(l, "## "); ok {
			headings[h] = true
		}
	}
	quoted := regexp.MustCompile(`"([^"]+)"`)
	for _, cmd := range [][]string{
		{"policy", "check"}, {"sign"}, {"seal"}, {"accept"}, {"edit"}, {"rekey"}, {"move"},
		{"operator-key", "add"}, {"trust", "add"}, {"trust", "add-operator"}, {"serve"}, {"signing-key", "show"},
		{"token"}, {"token", "create"}, {"token", "list"}, {"token", "rotate"}, {"token", "revoke"},
		{"minter-status"}, {"render"}, {"ledger"}, {"ledger", "accept"}, {"ledger", "show"},
	} {
		res := mm(t, append(cmd, "--help")...)
		help := strings.Join(strings.Fields(res.stdout), " ")
		_, after, ok := strings.Cut(help, "docs/operator-guide.md")
		if !ok {
			t.Errorf("mintmark %s --help names no runbook:\n%s", strings.Join(cmd, " "), res.stdout)
			continue
		}
		names := quoted.FindAllStringSubmatch(after, -1)
		if len(names) == 0 {
			t.Errorf("mintmark %s --help names no runbook heading:\n%s", strings.Join(cmd, " "), res.stdout)
		}
		for _, n := range names {
			if !headings[n[1]] {
				t.Errorf("mintmark %s --help names %q, which is not a heading of docs/operator-guide.md", strings.Join(cmd, " "), n[1])
			}
		}
	}
}
