package archtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// scripts/ci-passed.sh, with a stand-in for gh: it passes only when build, test, vulncheck and
// image each completed with success, run by GitHub Actions; anything else, or an API error,
// fails, so the release gate never releases a commit CI did not pass (Phase 1 review J2).
func TestCIPassed_FailsClosed(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(root, "scripts", "ci-passed.sh"))
	if err != nil {
		t.Fatal(err)
	}
	all := "build completed success\ntest completed success\nvulncheck completed success\nimage completed success\nchanges completed success\n"
	cases := []struct {
		name, out string
		apiFails  bool
		pass      bool
	}{
		{name: "all passed", out: all, pass: true},
		{name: "one missing", out: strings.Replace(all, "image completed success\n", "", 1)},
		{name: "one failed", out: strings.Replace(all, "test completed success", "test completed failure", 1)},
		{name: "one running", out: strings.Replace(all, "build completed success", "build in_progress null", 1)},
		{name: "one skipped", out: strings.Replace(all, "vulncheck completed success", "vulncheck completed skipped", 1)},
		{name: "one cancelled", out: strings.Replace(all, "image completed success", "image completed cancelled", 1)},
		{name: "a second run failed", out: all + "test completed failure\n"},
		{name: "api error", apiFails: true},
		{name: "no runs", out: ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bin := t.TempDir()
			out := filepath.Join(bin, "out")
			if err := os.WriteFile(out, []byte(c.out), 0o644); err != nil {
				t.Fatal(err)
			}
			gh := "#!/usr/bin/env bash\ncat '" + out + "'\n"
			if c.apiFails {
				gh = "#!/usr/bin/env bash\necho 'gh: Server Error (HTTP 502)' >&2\nexit 1\n"
			}
			if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(gh), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(script, "o/r", "0123abc")
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			var stderr strings.Builder
			cmd.Stderr = &stderr
			err := cmd.Run()
			if c.pass && err != nil {
				t.Fatalf("want pass, got %v: %s", err, stderr.String())
			}
			if !c.pass && err == nil {
				t.Fatal("want failure, got pass")
			}
		})
	}
}

// CI does not run again for a tag (Phase 1 review J2): ci.yml's push trigger names no tags, and
// the jobs the release gate requires are ci.yml's own job names.
func TestCIPassed_MatchesCI(t *testing.T) {
	var wf struct {
		On struct {
			Push map[string]any `yaml:"push"`
		} `yaml:"on"`
		Jobs map[string]any `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, ".github/workflows/ci.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"tags", "tags-ignore"} {
		if _, ok := wf.On.Push[k]; ok {
			t.Errorf("ci.yml push has %s: a version tag's commit already passed CI on main", k)
		}
	}
	script := readFile(t, "scripts/ci-passed.sh")
	for _, job := range []string{"build", "test", "vulncheck", "image"} {
		if _, ok := wf.Jobs[job]; !ok {
			t.Errorf("ci.yml has no job %q, which scripts/ci-passed.sh requires", job)
		}
	}
	if !strings.Contains(script, "required=(build test vulncheck image)") {
		t.Error("scripts/ci-passed.sh does not require build, test, vulncheck and image")
	}
}
