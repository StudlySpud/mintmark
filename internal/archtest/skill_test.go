package archtest

import (
	"regexp"
	"strings"
	"testing"
)

// TestSkill_CoversWhatItPromises: skills/mintmark/SKILL.md is in the Agent Skills format (front
// matter with name and description) and covers every point the agent skill promises: when not to
// mint, names with the service prefix, rotation per secret with "when unsure, forbidden", the
// rules, a secret added alone, the index conflict, each error, and mint rather than the API.
func TestSkill_CoversWhatItPromises(t *testing.T) {
	s := readFile(t, "skills/mintmark/SKILL.md")
	fm, body, ok := strings.Cut(strings.TrimPrefix(s, "---\n"), "\n---\n")
	if !strings.HasPrefix(s, "---\n") || !ok {
		t.Fatal("SKILL.md has no front matter")
	}
	if !regexp.MustCompile(`(?m)^name: mintmark$`).MatchString(fm) {
		t.Error("front matter: name must be mintmark")
	}
	d := regexp.MustCompile(`(?m)^description: (.+)$`).FindStringSubmatch(fm)
	if d == nil || len(d[1]) > 1024 || strings.ContainsAny(d[1], "<>") {
		t.Error("front matter: description missing, over 1024 characters, or holding angle brackets")
	}
	for _, want := range []string{
		"issued by someone else", "must know or type", // when not to use it
		"service's prefix", "`hex:SIZE`", // names and types
		"When unsure, `forbidden`", "encrypts stored data", // rotation per secret
		"exactly as written", "Never try to decrypt", "Never edit or create a secret file by hand",
		"Run `mintmark verify` before pushing",
		"new mint of that one name alone", // adding a secret
		"merge conflict in `mintmark.index`", "`mintmark index`",
		"never by calling the minter's API",         // FR-022
		"| 1 |", "| 2 |", "| 3 |", "| 4 |", "| 5 |", // each exit status
		"${MYAPP_", ":?minted by Mintmark", // mapping to the app's names in compose, refusing an empty value
		"mintmark verify --base", // the rotation check, as CI runs it
	} {
		if !strings.Contains(body, want) {
			t.Errorf("SKILL.md does not cover %q", want)
		}
	}
}
