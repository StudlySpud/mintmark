package archtest

import (
	"os"
	"path/filepath"
	"regexp"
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

// TestWorkflows_CIRunsEverything_FR021: CI runs on every push and pull request and weekly, as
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
	// A step or job that is allowed to fail would let a failure through.
	if strings.Contains(raw, "continue-on-error") {
		t.Error("ci.yml has continue-on-error: every step must be able to fail the run")
	}

	var wf struct {
		Jobs map[string]struct {
			TimeoutMinutes int `yaml:"timeout-minutes"`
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
		"build":     {"go env GOVERSION", "gofmt -l .", "go build ./...", "go vet ./..."},
		"test":      {"scripts/install-tools.sh", "go test -race ./..."},
		"vulncheck": {"scripts/install-tools.sh", "govulncheck ./..."},
		"image": {"docker build", "examples/local/setup.sh", "container.sh\" up", "mintmark verify --base",
			"memory.swap.max", "Max core file size"},
	}
	noGo := map[string]bool{}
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
		for _, st := range job.Steps {
			all = append(all, st.Run)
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
