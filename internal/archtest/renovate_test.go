package archtest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

type renovateConfig struct {
	Extends        []string `json:"extends"`
	Automerge      *bool    `json:"automerge"`
	CustomManagers []struct {
		ManagerFilePatterns []string `json:"managerFilePatterns"`
	} `json:"customManagers"`
	PackageRules []struct {
		MatchPackageNames []string `json:"matchPackageNames"`
		GroupName         string   `json:"groupName"`
		Automerge         *bool    `json:"automerge"`
		MatchManagers     []string `json:"matchManagers"`
		MatchUpdateTypes  []string `json:"matchUpdateTypes"`
	} `json:"packageRules"`
}

// TestRenovate_FR023: Renovate merges nothing by itself except digest-only bumps of the
// Dockerfile's base images (checked in full by TestRenovate_BaseImagesGrouped), pins action digests, watches the tool
// versions in the install script, and keeps the SOPS Go module and the sops command line in one
// pull request (N10).
func TestRenovate_FR023(t *testing.T) {
	var cfg renovateConfig
	dec := json.NewDecoder(strings.NewReader(readFile(t, "renovate.json")))
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("renovate.json: %v", err)
	}
	if cfg.Automerge == nil || *cfg.Automerge {
		t.Error("renovate.json must set automerge to false")
	}
	for _, r := range cfg.PackageRules {
		digestOnly := slices.Equal(r.MatchManagers, []string{"dockerfile"}) &&
			slices.Equal(r.MatchUpdateTypes, []string{"digest", "pinDigest"})
		if r.Automerge != nil && *r.Automerge && !digestOnly {
			t.Errorf("a package rule turns automerge on: %v", r.MatchPackageNames)
		}
	}
	if !slices.Contains(cfg.Extends, "helpers:pinGitHubActionDigests") {
		t.Error("renovate.json does not pin GitHub Action digests")
	}
	watched := false
	for _, m := range cfg.CustomManagers {
		for _, p := range m.ManagerFilePatterns {
			watched = watched || strings.Contains(p, "install-tools")
		}
	}
	if !watched {
		t.Error("renovate.json does not watch scripts/install-tools.sh")
	}
	grouped := false
	for _, r := range cfg.PackageRules {
		if slices.Contains(r.MatchPackageNames, "github.com/getsops/sops/v3") &&
			slices.Contains(r.MatchPackageNames, "getsops/sops") && r.GroupName != "" {
			grouped = true
		}
	}
	if !grouped {
		t.Error("the SOPS Go module and the sops command line are not grouped")
	}
}

// TestRenovate_InstallScriptAnnotated: every version in the install script carries the
// annotation Renovate's custom manager reads, or Renovate would never raise it.
func TestRenovate_InstallScriptAnnotated(t *testing.T) {
	lines := strings.Split(readFile(t, "scripts/install-tools.sh"), "\n")
	n := 0
	for i, l := range lines {
		if strings.Contains(l, "_VERSION=") && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
			n++
			if i == 0 || !strings.HasPrefix(lines[i-1], "# renovate: datasource=") {
				t.Errorf("install-tools.sh:%d: %s has no renovate annotation above it", i+1, l)
			}
		}
	}
	if n == 0 {
		t.Error("no versions found in install-tools.sh")
	}
}
