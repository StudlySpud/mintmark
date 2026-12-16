package archtest

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// root is the repository root, from this package's directory.
const root = "../.."

func readFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestWorkflows_ActionsPinnedByCommit_FR022: every third-party action is pinned by a full
// 40-character commit hash, with the version it stands for in a comment (N10).
func TestWorkflows_ActionsPinnedByCommit_FR022(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(root, ".github/workflows/*.y*ml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflow files: %v", err)
	}
	uses := regexp.MustCompile(`^\s*(-\s+)?uses:\s*(\S+)(.*)$`)
	pinned := regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$`)
	n := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			m := uses.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			n++
			if !pinned.MatchString(m[2]) {
				t.Errorf("%s:%d: %s is not pinned by a full commit hash", filepath.Base(f), i+1, m[2])
			}
			if !regexp.MustCompile(`^\s+#\s*v\d`).MatchString(m[3]) {
				t.Errorf("%s:%d: %s has no version comment", filepath.Base(f), i+1, m[2])
			}
		}
	}
	if n == 0 {
		t.Error("no actions found: the test is not reading the workflows")
	}
}

// TestWorkflows_CIRunsEverything_FR021: CI runs on pushes, pull requests and weekly, as
// four jobs: build (pinned Go, gofmt, build, vet), test (the pinned tools, the race-enabled
// tests, with history for verify --base), vulncheck (govulncheck) and image (the Dockerfile,
// research R9 of milestone 4; the image itself builds with the Go the Dockerfile pins, and the
// job's setup-go builds the mintmark that sets up the test kit whose container it then runs). Each job is checked for its
// own steps, so moving a step to another job, or dropping a job, fails (N10).
func TestWorkflows_CIRunsEverything_FR021(t *testing.T) {
	raw := readFile(t, ".github/workflows/ci.yml")
	for _, want := range []string{"\n  push:", "\n  pull_request:", "\n  schedule:"} {
		if !strings.Contains(raw, want) {
			t.Errorf("ci.yml does not run on %q", strings.TrimSpace(want))
		}
	}
	// Only the weekly issue job may write issues (FR-008).
	if n := strings.Count(raw, "issues: write"); n != 1 {
		t.Errorf("ci.yml grants issues: write %d times: only the vulncheck-issue job may", n)
	}
	// A step or job that is allowed to fail would let a failure through.
	if strings.Contains(raw, "continue-on-error") {
		t.Error("ci.yml has continue-on-error: every step must be able to fail the run")
	}

	var wf struct {
		Jobs map[string]struct {
			TimeoutMinutes int    `yaml:"timeout-minutes"`
			Needs          string `yaml:"needs"`
			If             string `yaml:"if"`
			Steps          []struct {
				Uses string            `yaml:"uses"`
				Run  string            `yaml:"run"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"build":     {"go env GOVERSION", "gofmt -l .", "go build ./...", "go vet ./...", "scripts/install-tools.sh --release-tools"},
		"test":      {"scripts/install-tools.sh", "go test -race -count=1 ./..."},
		"vulncheck": {"scripts/install-tools.sh", "govulncheck ./..."},
		"image": {"docker/build-push-action@", "examples/local/setup.sh", "container.sh\" up", "mintmark verify --base",
			"memory.swap.max", "Max core file size"},
		"changes": {"dorny/paths-filter@"},
		// Weekly and manual runs on main only, so it is not one of main's required checks.
		"vulncheck-issue": {"scripts/install-tools.sh", "govulncheck -format json ./...", "scripts/security-issue.sh govulncheck"},
	}
	noGo := map[string]bool{"changes": true}
	for name := range wf.Jobs {
		if want[name] == nil {
			t.Errorf("ci.yml has a job %q this test does not know: add what it must run", name)
		}
	}
	for name, runs := range want {
		job, ok := wf.Jobs[name]
		if !ok {
			t.Errorf("ci.yml has no %s job", name)
			continue
		}
		if job.TimeoutMinutes == 0 {
			t.Errorf("job %s has no timeout-minutes", name)
		}
		var all []string
		setupGo, depth := false, ""
		if name == "vulncheck-issue" {
			cond := strings.Join(strings.Fields(job.If), " ")
			if job.Needs != "" || cond != "${{ (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') && github.ref == 'refs/heads/main' }}" {
				t.Errorf("job %s needs %q if %q: it must run only on the weekly or a manual run on main (FR-008)", name, job.Needs, job.If)
			}
		} else if name != "changes" {
			// A skipped job reports success to the required checks, so each job may be skipped
			// only on the changes job's word: if changes fails, the job must run, not skip.
			cond := strings.Join(strings.Fields(job.If), " ")
			if job.Needs != "changes" || !strings.HasPrefix(cond, "${{ !cancelled() && (needs.changes.result != 'success' || needs.changes.outputs.") {
				t.Errorf("job %s needs %q if %q: it must need changes and run whenever changes did not succeed", name, job.Needs, job.If)
			}
		}
		for _, st := range job.Steps {
			all = append(all, st.Run, st.Uses)
			if strings.HasPrefix(st.Uses, "actions/setup-go@") && st.With["go-version-file"] == "go.mod" {
				setupGo = true
			}
			if strings.HasPrefix(st.Uses, "actions/checkout@") {
				depth = st.With["fetch-depth"]
			}
		}
		if !setupGo && !noGo[name] {
			t.Errorf("job %s does not set up Go from go.mod", name)
		}
		for _, r := range runs {
			if !strings.Contains(strings.Join(all, "\n"), r) {
				t.Errorf("job %s does not run %q", name, r)
			}
		}
		if name == "test" && depth != "0" {
			t.Errorf("job test checks out with fetch-depth %q: the tests and verify --base need history (0)", depth)
		}
	}
}

// TestInstallTools_EveryDownloadChecked_FR022: the install script downloads only through
// fetch(), which checks a SHA-256 pinned in the script, and installs govulncheck at a pinned
// version, never @latest.
func TestInstallTools_EveryDownloadChecked_FR022(t *testing.T) {
	s := readFile(t, "scripts/install-tools.sh")
	lines := strings.Split(s, "\n")

	// Downloads: curl or wget is invoked only inside fetch(), which checks the sum.
	download := regexp.MustCompile(`\b(curl|wget)\s+-`)
	inFetch := false
	for i, l := range lines {
		switch {
		case strings.HasPrefix(l, "fetch() {"):
			inFetch = true
		case inFetch && l == "}":
			inFetch = false
		case download.MatchString(l) && !strings.HasPrefix(strings.TrimSpace(l), "#") && !inFetch:
			t.Errorf("install-tools.sh:%d downloads outside fetch(): %s", i+1, l)
		}
	}
	if !strings.Contains(s, `sha256sum -c`) {
		t.Error("fetch() does not check a SHA-256")
	}

	// Every SHA-256 the script pins is a full hex digest, and every architecture it installs for
	// has one.
	sums := regexp.MustCompile(`(?m)^([A-Z0-9_]+_SHA256_[A-Z0-9_]+)=(\S*)$`).FindAllStringSubmatch(s, -1)
	if len(sums) == 0 {
		t.Fatal("no pinned SHA-256 sums found")
	}
	for _, m := range sums {
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(m[2]) {
			t.Errorf("%s=%q is not a SHA-256", m[1], m[2])
		}
	}
	for _, arch := range []string{"AMD64", "ARM64"} {
		for _, tool := range []string{"SOPS", "AGE"} {
			if !strings.Contains(s, tool+"_SHA256_LINUX_"+arch+"=") {
				t.Errorf("no pinned %s SHA-256 for linux %s", strings.ToLower(tool), strings.ToLower(arch))
			}
		}
	}

	// Versions are exact.
	if !regexp.MustCompile(`(?m)^SOPS_VERSION=\d+\.\d+\.\d+$`).MatchString(s) {
		t.Error("SOPS_VERSION is not an exact version")
	}
	if !regexp.MustCompile(`(?m)^AGE_VERSION=\d+\.\d+\.\d+$`).MatchString(s) {
		t.Error("AGE_VERSION is not an exact version")
	}
	if !regexp.MustCompile(`(?m)^GOVULNCHECK_VERSION=v\d+\.\d+\.\d+$`).MatchString(s) {
		t.Error("GOVULNCHECK_VERSION is not an exact version")
	}
	if strings.Contains(s, "@latest") {
		t.Error("install-tools.sh installs something @latest")
	}
}

// TestGoMod_ToolchainPinned_FR022: go.mod pins an exact Go toolchain.
func TestGoMod_ToolchainPinned_FR022(t *testing.T) {
	if !regexp.MustCompile(`(?m)^toolchain go\d+\.\d+\.\d+$`).MatchString(readFile(t, "go.mod")) {
		t.Error("go.mod has no exact toolchain line")
	}
}

// TestWorkflows_CICancelsOnlyOffMain: a newer push cancels an older run on the same branch or
// pull request, but never on main, so every commit on main is checked.
func TestWorkflows_CICancelsOnlyOffMain(t *testing.T) {
	var wf struct {
		Concurrency struct {
			Group  string `yaml:"group"`
			Cancel string `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, ".github/workflows/ci.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(wf.Concurrency.Group, "github.event_name") || !strings.Contains(wf.Concurrency.Group, "github.ref") {
		t.Errorf("concurrency group %q: want one group per event and ref", wf.Concurrency.Group)
	}
	if wf.Concurrency.Cancel != "${{ github.ref != 'refs/heads/main' }}" {
		t.Errorf("cancel-in-progress is %q: runs on main must never be cancelled", wf.Concurrency.Cancel)
	}
}

// TestWorkflows_CISkipsOnlyFilesNoTestReads: CI skips every job for a change to files that
// match neither of the changes job's filters, so no test may read such a file. Each string
// in a test file that names a file or directory in the repository must match the code or
// testdocs filter; a new test that reads, say, CHANGELOG.md fails here until the filter
// sends changes to it to the tests.
func TestWorkflows_CISkipsOnlyFilesNoTestReads(t *testing.T) {
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, ".github/workflows/ci.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	var filters map[string][]string
	for _, st := range wf.Jobs["changes"].Steps {
		if strings.HasPrefix(st.Uses, "dorny/paths-filter@") {
			if q := st.With["predicate-quantifier"]; q != "some-with-excludes" {
				t.Fatalf("paths-filter predicate-quantifier is %q; this test reads its filters as some-with-excludes", q)
			}
			if err := yaml.Unmarshal([]byte(st.With["filters"]), &filters); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A change to the install script tries the release tools' pins before merge (Phase 1 review M3).
	if !slices.Contains(filters["releasetools"], "scripts/install-tools.sh") {
		t.Errorf("the changes job's releasetools filter %v does not watch scripts/install-tools.sh", filters["releasetools"])
	}
	if len(filters["code"]) == 0 || len(filters["testdocs"]) == 0 {
		t.Fatalf("no code and testdocs filters in the changes job: %v", filters)
	}
	// some-with-excludes: a path matches when it matches a pattern and no negated one.
	matches := func(filter []string, p string) bool {
		in := false
		for _, pat := range filter {
			neg := strings.HasPrefix(pat, "!")
			if globRE(strings.TrimPrefix(pat, "!")).MatchString(p) {
				if neg {
					return false
				}
				in = true
			}
		}
		return in
	}
	// The matcher must agree with the filter on the files it is meant to tell apart.
	for p, want := range map[string]string{
		"internal/serve/serve.go": "code", "docs/operator-guide.md": "testdocs", "README.md": "testdocs",
		"docs/history/specs/003-serve-mint-tokens/quickstart.md": "", "docs/history/product-spec-v1.md": "",
		"specs/007-next/spec.md": "",
		"CHANGELOG.md":           "", ".github/workflows/ci.yml": "code", "examples/local/setup.sh": "code",
		"skills/mintmark/SKILL.md": "testdocs", "examples/integration/README.md": "testdocs",
	} {
		got := ""
		if matches(filters["code"], p) {
			got = "code"
		} else if matches(filters["testdocs"], p) {
			got = "testdocs"
		}
		if got != want {
			t.Errorf("%s classed as %q, want %q", p, got, want)
		}
	}

	lit := regexp.MustCompile(`"([A-Za-z0-9_./-]+)"`)
	checked := 0
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		rel, _ := filepath.Rel(root, p)
		// This file names skipped paths on purpose, as the matcher's own examples.
		if d.IsDir() || !strings.HasSuffix(p, "_test.go") || rel == "internal/archtest/workflows_test.go" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range lit.FindAllStringSubmatch(string(b), -1) {
			name := m[1]
			for strings.HasPrefix(name, "../") {
				name = strings.TrimPrefix(name, "../")
			}
			if name == "" || name == "." || name == ".." {
				continue
			}
			fi, err := os.Stat(filepath.Join(root, name))
			if err != nil {
				continue
			}
			probe := name
			if fi.IsDir() {
				probe = name + "/any-file"
			}
			checked++
			if !matches(filters["code"], probe) && !matches(filters["testdocs"], probe) {
				t.Errorf("%s names %q, but a change only to it skips CI: add it to the testdocs filter in ci.yml", rel, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Error("found no repository paths in the tests: the test is not reading them")
	}
}

// globRE turns a paths-filter glob (*, ** and literal text) into an anchored regexp.
func globRE(g string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(g); i++ {
		switch {
		case strings.HasPrefix(g[i:], "**/"):
			b.WriteString("(?:.*/)?")
			i += 2
		case strings.HasPrefix(g[i:], "**"):
			b.WriteString(".*")
			i++
		case g[i] == '*':
			b.WriteString("[^/]*")
		default:
			b.WriteString(regexp.QuoteMeta(g[i : i+1]))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}
