package archtest

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

type renovateConfig struct {
	Extends    []string `json:"extends"`
	Automerge  *bool    `json:"automerge"`
	VulnAlerts *struct {
		Labels    []string `json:"labels"`
		Automerge *bool    `json:"automerge"`
	} `json:"vulnerabilityAlerts"`
	OSVAlerts      bool `json:"osvVulnerabilityAlerts"`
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
	// A security fix arrives as a pull request labelled "security", never merged by itself, and
	// OSV's database is read too (FR-010; docs/releasing.md, *When to release*).
	if cfg.VulnAlerts == nil || !slices.Contains(cfg.VulnAlerts.Labels, "security") ||
		cfg.VulnAlerts.Automerge == nil || *cfg.VulnAlerts.Automerge {
		t.Error("renovate.json vulnerabilityAlerts must label pull requests security and not automerge them")
	}
	if !cfg.OSVAlerts {
		t.Error("renovate.json does not turn on osvVulnerabilityAlerts")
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

// TestRenovate_ActionCosignTracked: the cosign the Action installs is annotated for Renovate and
// matches the version the install script pins, so releases are signed and checked alike.
func TestRenovate_ActionCosignTracked(t *testing.T) {
	action := readFile(t, "action.yml")
	tools := readFile(t, "scripts/install-tools.sh")
	m := regexp.MustCompile(`(?m)^COSIGN_VERSION=(\S+)$`).FindStringSubmatch(tools)
	if m == nil {
		t.Fatal("no COSIGN_VERSION in install-tools.sh")
	}
	want := "# renovate: datasource=github-releases depName=sigstore/cosign\n        cosign-release: v" + m[1] + "\n"
	if !strings.Contains(action, want) {
		t.Errorf("action.yml does not install cosign v%s under a renovate annotation", m[1])
	}
	if !strings.Contains(readFile(t, "renovate.json"), `"/^action\\.yml$/"`) {
		t.Error("renovate.json does not watch action.yml")
	}
}
