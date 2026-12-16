package archtest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The documentation's link rules (docs/history/specs/006-release-ready/contracts/docs-layout.md): depth is
// findable from the "If this happens" index, every runbook a message names exists, nothing
// outside docs/history/ cites the frozen product spec or its requirement numbers, every relative
// link resolves, and every install guide ends by saying where to go next (FR-018 to FR-020,
// FR-040 to FR-043).

// userDocs are the maintained Markdown files: README.md, SECURITY.md, CONTRIBUTING.md, docs/
// (not history/, and not decisions/, which are dated records), skills/ and examples/.
func userDocs(t *testing.T) []string {
	t.Helper()
	files := []string{"README.md", "SECURITY.md"}
	if _, err := os.Stat(filepath.Join(root, "CONTRIBUTING.md")); err == nil {
		files = append(files, "CONTRIBUTING.md")
	}
	for _, dir := range []string{"docs", "skills", "examples"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) && p == filepath.Join(root, dir) {
					return fs.SkipDir
				}
				return err
			}
			rel, _ := filepath.Rel(root, p)
			if d.IsDir() && (rel == filepath.Join("docs", "history") || rel == filepath.Join("docs", "decisions")) {
				return fs.SkipDir
			}
			if !d.IsDir() && strings.HasSuffix(p, ".md") {
				files = append(files, rel)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

// anchor is GitHub's heading anchor: lower case, punctuation other than "-" and "_" dropped,
// spaces to hyphens.
func anchor(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	var b strings.Builder
	for _, r := range h {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r > 127:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// anchors lists a Markdown file's heading anchors, outside fenced blocks, with GitHub's -1, -2
// suffixes for repeats.
func anchors(text string) map[string]bool {
	out := map[string]bool{}
	seen := map[string]int{}
	fenced := false
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			fenced = !fenced
			continue
		}
		if fenced || !strings.HasPrefix(l, "#") {
			continue
		}
		h := strings.TrimLeft(l, "#")
		if !strings.HasPrefix(h, " ") {
			continue
		}
		a := anchor(strings.ReplaceAll(h, "`", ""))
		if n := seen[a]; n > 0 {
			out[a+"-"+itoa(n)] = true
		} else {
			out[a] = true
		}
		seen[a]++
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for ; n > 0; n /= 10 {
		d = append([]byte{byte('0' + n%10)}, d...)
	}
	return string(d)
}

// withoutFences drops fenced code blocks and inline code spans, where a link or a number is an
// example rather than prose.
func withoutFences(text string) string {
	var b strings.Builder
	fenced := false
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			fenced = !fenced
			b.WriteString("\n")
			continue
		}
		if !fenced {
			b.WriteString(regexp.MustCompile("`[^`]*`").ReplaceAllString(l, ""))
		}
		b.WriteString("\n")
	}
	return b.String()
}

var mdLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// Rule 5: every relative link in the maintained docs resolves, anchor included.
func TestDocs_RelativeLinksResolve(t *testing.T) {
	cache := map[string]map[string]bool{}
	for _, rel := range userDocs(t) {
		text := withoutFences(readFile(t, rel))
		for _, m := range mdLink.FindAllStringSubmatch(text, -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			path, frag, _ := strings.Cut(target, "#")
			dest := rel
			if path != "" {
				dest = filepath.Clean(filepath.Join(filepath.Dir(rel), path))
			}
			info, err := os.Stat(filepath.Join(root, dest))
			if err != nil {
				t.Errorf("%s: link %q: %s does not exist", rel, target, dest)
				continue
			}
			if frag == "" || info.IsDir() {
				continue
			}
			if cache[dest] == nil {
				cache[dest] = anchors(readFile(t, dest))
			}
			if !cache[dest][frag] {
				t.Errorf("%s: link %q: %s has no heading #%s", rel, target, dest, frag)
			}
		}
	}
}

// Rules 3 and 4: no requirement numbers of the frozen product spec, and no links to it or to
// the feature specs, outside docs/history/.
func TestDocs_NoRequirementNumbersOrOldSpecLinks(t *testing.T) {
	reqNum := regexp.MustCompile(`\b[FN][0-9]{1,2}\b`)
	specRef := regexp.MustCompile(`(?i)product spec|\bsection [0-9]+(\.[0-9]+)?\b`)
	for _, rel := range userDocs(t) {
		raw := readFile(t, rel)
		for i, l := range strings.Split(withoutFences(raw), "\n") {
			if m := reqNum.FindString(l); m != "" {
				t.Errorf("%s:%d: requirement number %s: say what it means instead", rel, i+1, m)
			}
			if m := specRef.FindString(l); m != "" {
				t.Errorf("%s:%d: %q points into the frozen product spec: say it here or link the doc that does", rel, i+1, m)
			}
		}
		for _, old := range []string{"product-spec.md", "](specs/", "](../specs/", "](../../specs/"} {
			if strings.Contains(raw, old) {
				t.Errorf("%s links to %q: the product spec and feature specs are history (docs/history/)", rel, old)
			}
		}
	}
}

// Rule 1: every runbook (a "## " heading of the operator guide) is linked from its opening
// "If this happens" index.
func TestDocs_IfThisHappensIndexCoversEveryRunbook(t *testing.T) {
	guide := readFile(t, "docs/operator-guide.md")
	start := strings.Index(guide, "\n## If this happens\n")
	if start < 0 {
		t.Fatal(`docs/operator-guide.md has no "## If this happens" section`)
	}
	rest := guide[start+1:]
	end := strings.Index(rest[3:], "\n## ")
	if end < 0 {
		t.Fatal("the If this happens index is the whole guide")
	}
	index := rest[:end+3]
	if first := strings.Index(guide, "\n## "); first != start {
		t.Error(`the operator guide must open with "## If this happens", before any runbook`)
	}
	linked := map[string]bool{}
	for _, m := range mdLink.FindAllStringSubmatch(index, -1) {
		if _, frag, ok := strings.Cut(m[1], "#"); ok {
			linked[frag] = true
		}
	}
	n := 0
	for _, l := range strings.Split(withoutFencesKeepCode(guide), "\n") {
		h, ok := strings.CutPrefix(l, "## ")
		if !ok || h == "If this happens" {
			continue
		}
		n++
		if !linked[anchor(strings.ReplaceAll(h, "`", ""))] {
			t.Errorf("runbook %q is not linked from the If this happens index", h)
		}
	}
	if n < 10 {
		t.Errorf("found only %d runbooks in the operator guide", n)
	}
}

func withoutFencesKeepCode(text string) string {
	var b strings.Builder
	fenced := false
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			fenced = !fenced
		} else if !fenced {
			b.WriteString(l)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// Rule 2: every runbook named in product code ("docs/operator-guide.md, \"Heading\"", as
// messages and help text name them) is a heading of the operator guide.
func TestDocs_RunbooksNamedInCodeExist(t *testing.T) {
	headings := map[string]bool{}
	for _, l := range strings.Split(withoutFencesKeepCode(readFile(t, "docs/operator-guide.md")), "\n") {
		if h, ok := strings.CutPrefix(l, "## "); ok {
			headings[h] = true
		}
	}
	q := `\\?"[^"\\]{1,80}\\?"`
	named := regexp.MustCompile(`operator-guide\.md,?\s+(` + q + `(?:(?:,\s*|,?\s+and\s+|,?\s+or\s+)` + q + `)*)`)
	quoted := regexp.MustCompile(`\\?"([^"\\]+)\\?"`)
	n := 0
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			if filepath.Dir(rel) == filepath.Join("internal", "runbook") {
				return nil // its own test checks its headings against the guide
			}
			// A message built at run time names a runbook through internal/runbook, one way
			// everywhere; only help text (a raw string) spells the reference out.
			if strings.Contains(string(b), `operator-guide.md, \"`) {
				t.Errorf("%s names a runbook in a message by hand: use runbook.See or runbook.Ref", rel)
			}
			// Help text wraps lines; join them so a heading split across two lines is whole.
			src := regexp.MustCompile(`\s*\n\s*`).ReplaceAllString(string(b), " ")
			for _, m := range named.FindAllStringSubmatch(src, -1) {
				for _, q := range quoted.FindAllStringSubmatch(m[1], -1) {
					n++
					if !headings[q[1]] {
						t.Errorf("%s names runbook %q, which is not a heading of docs/operator-guide.md", rel, q[1])
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 20 {
		t.Errorf("found only %d runbook names in the code: the pattern no longer matches", n)
	}
}

// Rule 6: each install guide and the day-1 path end with "Where to go next".
func TestDocs_GuidesEndWithWhereToGoNext(t *testing.T) {
	for _, rel := range []string{"docs/getting-started.md", "docs/install/workstation.md", "docs/install/ci.md",
		"docs/install/minter.md", "docs/install/deploy-host.md", "docs/install/agent.md"} {
		text := withoutFencesKeepCode(readFile(t, rel))
		i := strings.LastIndex(text, "\n## ")
		if i < 0 || !strings.HasPrefix(text[i:], "\n## Where to go next\n") {
			t.Errorf("%s does not end with a \"## Where to go next\" section", rel)
		}
		// No step pipes a download into a shell (FR-021).
		if regexp.MustCompile(`(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b`).MatchString(readFile(t, rel)) {
			t.Errorf("%s pipes a download into a shell", rel)
		}
	}
}
