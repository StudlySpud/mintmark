package archtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The weekly security issue script (scripts/security-issue.sh), run in its dry-run mode from
// fixture reports: which issue it opens, comments on or closes (FR-008, FR-009).

const govulnReachable = `{"config":{"protocol_version":"v1.0.0"}}
{"osv":{"id":"GO-2099-0001"}}
{"finding":{"osv":"GO-2099-0001","fixed_version":"v0.99.0","trace":[{"module":"golang.org/x/net","version":"v0.1.0","package":"golang.org/x/net/html","function":"Parse"},{"module":"github.com/StudlySpud/mintmark","package":"github.com/StudlySpud/mintmark/internal/x","function":"Load"}]}}
{"finding":{"osv":"GO-2099-0001","fixed_version":"v0.99.0","trace":[{"module":"golang.org/x/net","version":"v0.1.0","package":"golang.org/x/net/html","function":"Render","receiver":"*Node"}]}}
{"finding":{"osv":"GO-2099-0002","fixed_version":"v1.2.3","trace":[{"module":"example.com/imported","version":"v1.0.0","package":"example.com/imported/p"}]}}
`

// Only imported, never called: not reachable, so no issue.
const govulnImportedOnly = `{"finding":{"osv":"GO-2099-0002","fixed_version":"v1.2.3","trace":[{"module":"example.com/imported","version":"v1.0.0","package":"example.com/imported/p"}]}}
{"finding":{"osv":"GO-2099-0003","trace":[{"module":"example.com/other","version":"v1.0.0"}]}}
`

const trivyFindings = `{"Results":[{"Target":"debian","Vulnerabilities":[
{"VulnerabilityID":"CVE-2099-1111","PkgName":"openssh-client","InstalledVersion":"1:10.0p1-1","FixedVersion":"1:10.0p1-2","Severity":"HIGH"},
{"VulnerabilityID":"CVE-2099-1111","PkgName":"openssh-client","InstalledVersion":"1:10.0p1-1","FixedVersion":"1:10.0p1-2","Severity":"HIGH"},
{"VulnerabilityID":"CVE-2099-2222","PkgName":"libc6","InstalledVersion":"2.41-1","FixedVersion":"2.41-2","Severity":"CRITICAL"}]},
{"Target":"mintmark","Class":"lang-pkgs"}]}`

const trivyClean = `{"Results":[{"Target":"debian"}]}`

func runSecurityIssue(t *testing.T, report, open string, args ...string) (string, int) {
	t.Helper()
	dir := t.TempDir()
	rep := filepath.Join(dir, "report.json")
	if err := os.WriteFile(rep, []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	openFile := filepath.Join(dir, "open.json")
	if err := os.WriteFile(openFile, []byte(open), 0o644); err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs(filepath.Join(root, "scripts", "security-issue.sh"))
	if err != nil {
		t.Fatal(err)
	}
	full := append([]string{args[0], rep}, args[1:]...)
	cmd := exec.Command(script, full...)
	cmd.Env = append(os.Environ(), "DRY_RUN=1", "OPEN_ISSUES="+openFile,
		"GITHUB_REPOSITORY=example/repo", "GITHUB_RUN_ID=42", "GITHUB_SERVER_URL=https://github.com")
	out, _ := cmd.CombinedOutput()
	return string(out), cmd.ProcessState.ExitCode()
}

func TestSecurityIssue_FR008_Govulncheck(t *testing.T) {
	const existing = `[{"number":7,"title":"govulncheck: reachable vulnerability"},{"number":8,"title":"Image scan: fixable High/Critical in v0.1.0"}]`
	cases := []struct {
		name, report, open string
		want, notWant      []string
	}{
		{"reachable opens an issue", govulnReachable, `[]`,
			[]string{"would: POST issues title=govulncheck: reachable vulnerability label=security",
				"| GO-2099-0001 | golang.org/x/net | v0.99.0 | *Node.Render, Parse |",
				"https://github.com/example/repo/actions/runs/42", "1 finding(s)"},
			[]string{"GO-2099-0002", "closing"}},
		{"reachable comments on the open issue", govulnReachable, existing,
			[]string{"commenting on issue #7", "would: POST issues/7/comments"},
			[]string{"opening", "#8"}},
		{"imported only closes the open issue", govulnImportedOnly, existing,
			[]string{"no findings", "closing issue #7", "would: PATCH issues/7 state=closed", "Clear as of"},
			[]string{"#8", "opening"}},
		{"nothing to do", govulnImportedOnly, `[]`,
			[]string{"no findings"}, []string{"would:"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, code := runSecurityIssue(t, c.report, c.open, "govulncheck")
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in:\n%s", w, out)
				}
			}
			for _, w := range c.notWant {
				if strings.Contains(out, w) {
					t.Errorf("unexpected %q in:\n%s", w, out)
				}
			}
		})
	}
}

func TestSecurityIssue_FR009_Trivy(t *testing.T) {
	const existing = `[{"number":7,"title":"govulncheck: reachable vulnerability"},{"number":8,"title":"Image scan: fixable High/Critical in v0.1.0"}]`
	out, code := runSecurityIssue(t, trivyFindings, `[]`, "trivy", "v0.1.1")
	if code != 0 || !strings.Contains(out, "title=Image scan: fixable High/Critical in v0.1.1") ||
		!strings.Contains(out, "| CVE-2099-2222 | libc6 | 2.41-1 | 2.41-2 | CRITICAL |") ||
		strings.Count(out, "CVE-2099-1111") != 1 || !strings.Contains(out, "2 finding(s)") {
		t.Errorf("findings, no open issue: exit %d\n%s", code, out)
	}
	// Most of the image's packages come with the digest-pinned base: a release alone keeps them.
	if !strings.Contains(out, "Update the Debian base image's digest in the Dockerfile, then release") {
		t.Errorf("the issue does not say to update the base image first:\n%s", out)
	}
	out, code = runSecurityIssue(t, trivyFindings, existing, "trivy", "v0.1.1")
	if code != 0 || !strings.Contains(out, "commenting on issue #8") || strings.Contains(out, "#7") ||
		!strings.Contains(out, "would: PATCH issues/8 title=Image scan: fixable High/Critical in v0.1.1") {
		t.Errorf("findings, open issue: exit %d\n%s", code, out)
	}
	// Same release, issue already named for it: no rename.
	out, code = runSecurityIssue(t, trivyFindings, existing, "trivy", "v0.1.0")
	if code != 0 || !strings.Contains(out, "commenting on issue #8") || strings.Contains(out, "PATCH") {
		t.Errorf("findings, same release: exit %d\n%s", code, out)
	}
	out, code = runSecurityIssue(t, trivyClean, existing, "trivy", "v0.1.1")
	if code != 0 || !strings.Contains(out, "closing issue #8") || strings.Contains(out, "#7") {
		t.Errorf("clean: exit %d\n%s", code, out)
	}
	for _, bad := range [][]string{{"trivy", "latest"}, {"trivy"}, {"other"}, {"govulncheck", "x"}} {
		out, code := runSecurityIssue(t, trivyClean, `[]`, bad...)
		if code == 0 {
			t.Errorf("%v: exit 0\n%s", bad, out)
		}
	}
	if out, code := runSecurityIssue(t, "not json", `[]`, "trivy", "v0.1.1"); code != 1 {
		t.Errorf("unreadable report: exit %d\n%s", code, out)
	}
}
