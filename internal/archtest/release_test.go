package archtest

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestRelease_GoReleaserConfig_M7: .goreleaser.yaml builds what milestone 7's spec promises and
// nothing else: Linux and macOS (no Windows: clarify 2026-12-16) on amd64 and arm64, reproducibly
// (-trimpath, no build ID, the commit's time; FR-004), with the version facts internal/version
// reads (FR-001); checksums.txt signed keylessly as one cosign bundle; the image from the
// Dockerfile's release target under its exact tag only (N21); and a draft release, published
// only after the workflow's checks (research R7).
func TestRelease_GoReleaserConfig_M7(t *testing.T) {
	raw := readFile(t, ".goreleaser.yaml")
	var cfg struct {
		Builds []struct {
			Goos         []string `yaml:"goos"`
			Goarch       []string `yaml:"goarch"`
			Flags        []string `yaml:"flags"`
			Ldflags      []string `yaml:"ldflags"`
			Env          []string `yaml:"env"`
			ModTimestamp string   `yaml:"mod_timestamp"`
		} `yaml:"builds"`
		Signs []struct {
			Cmd       string   `yaml:"cmd"`
			Artifacts string   `yaml:"artifacts"`
			Args      []string `yaml:"args"`
		} `yaml:"signs"`
		Dockers []struct {
			Images []string `yaml:"images"`
			Tags   []string `yaml:"tags"`
			Flags  []string `yaml:"flags"`
		} `yaml:"dockers_v2"`
		DockerSigns []struct {
			Cmd string `yaml:"cmd"`
		} `yaml:"docker_signs"`
		Release struct {
			Draft bool `yaml:"draft"`
		} `yaml:"release"`
		Checksum struct {
			Name string `yaml:"name_template"`
		} `yaml:"checksum"`
	}
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Builds) != 1 {
		t.Fatalf("want one build, got %d", len(cfg.Builds))
	}
	b := cfg.Builds[0]
	if strings.Join(b.Goos, ",") != "linux,darwin" || strings.Join(b.Goarch, ",") != "amd64,arm64" {
		t.Errorf("platforms %v x %v, want linux,darwin x amd64,arm64", b.Goos, b.Goarch)
	}
	if !contains(b.Flags, "-trimpath") || !contains(b.Env, "CGO_ENABLED=0") || b.ModTimestamp != "{{ .CommitTimestamp }}" {
		t.Errorf("build is not reproducible: flags %v env %v mod_timestamp %q", b.Flags, b.Env, b.ModTimestamp)
	}
	ld := strings.Join(b.Ldflags, " ")
	for _, want := range []string{"-buildid=",
		"-X github.com/StudlySpud/mintmark/internal/version.Version={{ .Tag }}",
		"-X github.com/StudlySpud/mintmark/internal/version.Commit={{ .FullCommit }}",
		"-X github.com/StudlySpud/mintmark/internal/version.Date={{ .CommitDate }}"} {
		if !strings.Contains(ld, want) {
			t.Errorf("ldflags lack %q", want)
		}
	}
	// The variables the ldflags set exist, as package-level strings.
	v := readFile(t, "internal/version/version.go")
	for _, name := range []string{"Version", "Commit", "Date"} {
		if !regexp.MustCompile(`(?m)^\s+` + name + `\s+string$`).MatchString(v) {
			t.Errorf("internal/version has no string variable %s for -X", name)
		}
	}
	if cfg.Checksum.Name != "checksums.txt" {
		t.Errorf("checksums file is %q, want checksums.txt", cfg.Checksum.Name)
	}
	if len(cfg.Signs) != 1 || cfg.Signs[0].Cmd != "cosign" || cfg.Signs[0].Artifacts != "checksum" ||
		!contains(cfg.Signs[0].Args, "sign-blob") || !contains(cfg.Signs[0].Args, "--bundle=${signature}") {
		t.Errorf("checksums.txt must be signed by cosign sign-blob --bundle: %+v", cfg.Signs)
	}
	if len(cfg.Dockers) != 1 {
		t.Fatalf("want one image, got %d", len(cfg.Dockers))
	}
	d := cfg.Dockers[0]
	if strings.Join(d.Images, ",") != "ghcr.io/studlyspud/mintmark" || strings.Join(d.Tags, ",") != "{{ .Tag }}" {
		t.Errorf("image %v tags %v: want ghcr.io/studlyspud/mintmark with only the exact tag", d.Images, d.Tags)
	}
	if !contains(d.Flags, "--target=release") {
		t.Errorf("image flags %v: want --target=release", d.Flags)
	}
	if len(cfg.DockerSigns) != 1 || cfg.DockerSigns[0].Cmd != "cosign" {
		t.Error("the image is not signed with cosign")
	}
	if !cfg.Release.Draft {
		t.Error("the release is not created as a draft: the workflow must check it before publishing")
	}
	if strings.Contains(raw, "latest") {
		t.Error(".goreleaser.yaml mentions latest: no floating tag")
	}
}

// TestRelease_Workflow_M7: release.yml runs only for v* tags, holds write permissions only in
// the release job, gates on a version tag on main with notes and an unused image tag, checks
// the draft as a user would, and publishes last (contracts/release.md).
func TestRelease_Workflow_M7(t *testing.T) {
	raw := readFile(t, ".github/workflows/release.yml")
	var wf struct {
		On struct {
			Push struct {
				Tags     []string `yaml:"tags"`
				Branches []string `yaml:"branches"`
			} `yaml:"push"`
		} `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			Needs          string            `yaml:"needs"`
			TimeoutMinutes int               `yaml:"timeout-minutes"`
			Permissions    map[string]string `yaml:"permissions"`
			Steps          []struct {
				Name string            `yaml:"name"`
				Run  string            `yaml:"run"`
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		t.Fatal(err)
	}
	if strings.Join(wf.On.Push.Tags, ",") != "v*" || len(wf.On.Push.Branches) != 0 {
		t.Errorf("release.yml must run only on v* tags, got tags %v branches %v", wf.On.Push.Tags, wf.On.Push.Branches)
	}
	if strings.Contains(raw, "pull_request") || strings.Contains(raw, "schedule:") || strings.Contains(raw, "workflow_dispatch") {
		t.Error("release.yml runs on something other than a tag push")
	}
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		t.Errorf("top-level permissions %v, want contents: read only", wf.Permissions)
	}
	gate, rel := wf.Jobs["gate"], wf.Jobs["release"]
	if len(wf.Jobs) != 2 || rel.Needs != "gate" {
		t.Fatalf("want jobs gate and release (needs gate), got %d jobs", len(wf.Jobs))
	}
	for name, j := range wf.Jobs {
		if j.TimeoutMinutes == 0 {
			t.Errorf("job %s has no timeout", name)
		}
		for k, v := range j.Permissions {
			if v == "write" && name != "release" {
				t.Errorf("job %s has %s: write", name, k)
			}
		}
	}
	if gate.Permissions["checks"] != "read" {
		t.Errorf("gate permissions %v: want checks: read, to see CI's results on the tag", gate.Permissions)
	}
	if rel.Permissions["id-token"] != "write" || rel.Permissions["contents"] != "write" || rel.Permissions["packages"] != "write" ||
		rel.Permissions["attestations"] != "write" {
		t.Errorf("release job permissions %v", rel.Permissions)
	}
	var g, r []string
	for _, s := range gate.Steps {
		g = append(g, s.Run)
	}
	for _, s := range rel.Steps {
		// An action step as one line, so the order below covers it: its name and what it attests.
		if action, _, ok := strings.Cut(s.Uses, "@"); ok {
			r = append(r, fmt.Sprintf("uses %s %s%s%s", action, s.With["subject-checksums"], s.With["subject-name"], s.With["subject-digest"]))
		}
		r = append(r, s.Run)
	}
	gs, rs := strings.Join(g, "\n"), strings.Join(r, "\n")
	// The checkout keeps no credentials, so a fetch in the gate fails on a private repository
	// (v0.1.0 stopped there): the gate reads origin/main from the full checkout instead.
	if strings.Contains(gs, "git fetch") {
		t.Error("gate runs git fetch: the checkout persists no credentials, so a private repository refuses it")
	}
	for _, want := range []string{`^v[0-9]+\.[0-9]+\.[0-9]+$`, "merge-base --is-ancestor", "scripts/release-notes.sh", "already exists",
		`scripts/ci-passed.sh "$GITHUB_REPOSITORY" "$GITHUB_SHA"`} {
		if !strings.Contains(gs, want) {
			t.Errorf("gate does not check %q", want)
		}
	}
	order := []string{"goreleaser release", "cosign attest",
		"uses actions/attest dist/checksums.txt", "uses actions/attest ${{ env.IMAGE }}${{ env.DIGEST }}",
		"cosign verify-blob", "sha256sum --check",
		`gh attestation verify "$1" --repo "$GITHUB_REPOSITORY" --cert-identity "$IDENTITY"`,
		`do provenance "$name"; done < checksums.txt`, `provenance "oci://$IMAGE@$DIGEST"`,
		"version --json", "cosign verify ", "cosign verify-attestation", `scripts/check-image.sh "$IMAGE@$pd" "$platform"`, "-F draft=false"}
	at := 0
	for _, want := range order {
		i := strings.Index(rs[at:], want)
		if i < 0 {
			t.Errorf("release job does not run %q after the steps before it", want)
			continue
		}
		at += i
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// TestRelease_ImageScan_FR009: the weekly image scan uses the pinned Trivy from install-tools
// (never a Trivy action), only fixable High/Critical, the newest published release, and the
// issue script; only its job may write issues (contracts/security-issues.md).
func TestRelease_ImageScan_FR009(t *testing.T) {
	raw := readFile(t, ".github/workflows/image-scan.yml")
	var wf struct {
		On          map[string]any    `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			TimeoutMinutes int               `yaml:"timeout-minutes"`
			Permissions    map[string]string `yaml:"permissions"`
			Steps          []struct {
				Uses string `yaml:"uses"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		t.Fatal(err)
	}
	if _, ok := wf.On["schedule"]; !ok || len(wf.On) != 2 {
		t.Errorf("image-scan.yml runs on %v: want schedule and workflow_dispatch only", wf.On)
	}
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		t.Errorf("image-scan.yml top-level permissions %v: want contents: read only", wf.Permissions)
	}
	job, ok := wf.Jobs["scan"]
	if !ok || len(wf.Jobs) != 1 {
		t.Fatalf("image-scan.yml jobs %v: want one job, scan", wf.Jobs)
	}
	if job.TimeoutMinutes == 0 || job.Permissions["issues"] != "write" || job.Permissions["packages"] != "read" {
		t.Errorf("scan job: timeout %d, permissions %v", job.TimeoutMinutes, job.Permissions)
	}
	var all strings.Builder
	for _, st := range job.Steps {
		if strings.Contains(strings.ToLower(st.Uses), "trivy") {
			t.Errorf("scan job uses %s: install Trivy with scripts/install-tools.sh instead", st.Uses)
		}
		all.WriteString(st.Run + "\n" + st.Uses + "\n")
	}
	for _, want := range []string{"scripts/install-tools.sh --release-tools", "select(.draft == false)",
		"trivy image --pkg-types os --ignore-unfixed --severity HIGH,CRITICAL", // Debian only: Go is govulncheck's (Phase 1 review J1)
		"ghcr.io/studlyspud/mintmark:$TAG",
		"scripts/security-issue.sh trivy", "exit 1",
		// Before the first release: the gate's registry check is tried (Phase 1 re-review N1).
		"scripts/image-tag-state.sh ghcr.io/studlyspud/mintmark:v0.0.0"} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("scan job does not run %q", want)
		}
	}
	if strings.Contains(raw, "latest") {
		t.Error("image-scan.yml mentions latest: scan an exact release tag")
	}
	if strings.Contains(raw, "    env:\n      GH_TOKEN") {
		t.Error("image-scan.yml gives the issue-writing token to the whole job: only the steps calling GitHub need it")
	}
}

// TestRelease_ReuseCheckedWhereThePushIs: the image-tag check runs in the same step as
// goreleaser release, before it, because "Re-run failed jobs" skips a passed gate and
// GoReleaser pushes the image before the draft exists (Phase 1 review M1). Every version-reuse
// and floating-tag check goes through scripts/image-tag-state.sh, which fails closed (M2), and
// the images the setup actions pull are pinned by digest (M4).
func TestRelease_ReuseCheckedWhereThePushIs(t *testing.T) {
	raw := readFile(t, ".github/workflows/release.yml")
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Run  string            `yaml:"run"`
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, st := range wf.Jobs["release"].Steps {
		if g := strings.Index(st.Run, "goreleaser release"); g >= 0 {
			c := strings.Index(st.Run, "scripts/image-tag-state.sh")
			found = c >= 0 && c < g
		}
		switch {
		case strings.HasPrefix(st.Uses, "docker/setup-qemu-action@"):
			if !strings.Contains(st.With["image"], "@sha256:") {
				t.Errorf("setup-qemu-action image %q is not pinned by digest", st.With["image"])
			}
		case strings.HasPrefix(st.Uses, "docker/setup-buildx-action@"):
			if !strings.Contains(st.With["driver-opts"], "@sha256:") {
				t.Errorf("setup-buildx-action driver-opts %q does not pin BuildKit by digest", st.With["driver-opts"])
			}
		}
	}
	if !found {
		t.Error("the release job does not check the image tag with scripts/image-tag-state.sh before goreleaser release, in the same step")
	}
	// An existence check that throws away the registry's error reads every failure as "absent".
	if regexp.MustCompile(`imagetools inspect[^\n]*>/dev/null 2>&1`).MatchString(raw) {
		t.Error("release.yml checks a tag with its error discarded: use scripts/image-tag-state.sh, which fails closed")
	}
	if n := strings.Count(raw, "image-tag-state.sh"); n < 3 {
		t.Errorf("image-tag-state.sh used %d times: the gate, the release step and the floating-tag check", n)
	}
}
