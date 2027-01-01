package archtest

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestDockerfile_BasesPinned_N10: every FROM of an outside image names a tag and a full sha256
// digest, so a build is reproducible and a base changes only through a reviewed pull request
// (N10, research R9). A FROM naming an earlier stage of the same Dockerfile pulls nothing.
func TestDockerfile_BasesPinned_N10(t *testing.T) {
	from := regexp.MustCompile(`(?m)^FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$`)
	pinned := regexp.MustCompile(`^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)
	ms := from.FindAllStringSubmatch(readFile(t, "Dockerfile"), -1)
	if len(ms) < 2 {
		t.Fatalf("found %d FROM lines, want at least the builder and the Debian base", len(ms))
	}
	stages := map[string]bool{}
	outside := 0
	for _, m := range ms {
		if stages[m[1]] {
			continue
		}
		outside++
		if !pinned.MatchString(m[1]) {
			t.Errorf("FROM %s is not pinned by tag and sha256 digest", m[1])
		}
		if m[2] != "" {
			stages[m[2]] = true
		}
	}
	if outside != 2 {
		t.Errorf("found %d outside base images, want 2 (golang and debian)", outside)
	}
}

// TestDockerfile_ReleaseTarget_M7: the published image (target release) and the source-built
// one (target final, the default, last) are the shared hardened base plus exactly one COPY of
// the binary, so hardening is written once and both images run the same way (research R6).
// Neither adds a tool: the image is not a CI tool (clarify Q1 of milestone 7).
func TestDockerfile_ReleaseTarget_M7(t *testing.T) {
	s := readFile(t, "Dockerfile")
	rel := strings.Index(s, "\nFROM base AS release\n")
	fin := strings.Index(s, "\nFROM base AS final\n")
	if rel < 0 || fin < 0 || fin < rel {
		t.Fatal("want stages `FROM base AS release` then `FROM base AS final`, final last")
	}
	release := strings.TrimSpace(s[rel+len("\nFROM base AS release\n") : fin])
	final := strings.TrimSpace(s[fin+len("\nFROM base AS final\n"):])
	if release != "ARG TARGETPLATFORM\nCOPY ${TARGETPLATFORM}/mintmark /mintmark" {
		t.Errorf("release stage must only copy the platform's release binary, got:\n%s", release)
	}
	if final != "COPY --from=build /out/mintmark /mintmark" {
		t.Errorf("final stage must only copy the built binary, got:\n%s", final)
	}
	if strings.Contains(s, " git") || strings.Contains(s, "install -y --no-install-recommends openssh-client git") {
		t.Error("the image installs git: it is the minter only, not a CI tool")
	}
}

// TestDockerfile_GoMatchesToolchain: the builder's Go is go.mod's toolchain, so the image's
// binary is built by the Go that CI tests with.
func TestDockerfile_GoMatchesToolchain(t *testing.T) {
	tc := regexp.MustCompile(`(?m)^toolchain go(\S+)$`).FindStringSubmatch(readFile(t, "go.mod"))
	if tc == nil {
		t.Fatal("go.mod has no toolchain line")
	}
	img := regexp.MustCompile(`(?m)^FROM\s+golang:([0-9.]+)-`).FindStringSubmatch(readFile(t, "Dockerfile"))
	if img == nil {
		t.Fatal("Dockerfile has no golang builder stage")
	}
	if img[1] != tc[1] {
		t.Errorf("Dockerfile builds with Go %s, go.mod pins %s", img[1], tc[1])
	}
}

// TestDockerfile_FinalStage_N8: the final stage is Debian slim with ssh-keygen from Debian's
// openssh-client package (invariant 2: the minter signs through it; research R9), from backports
// for post-quantum keys (issue #64) and without systemd, runs as the
// non-root user 65532, which exists so ssh-keygen can look it up, strips every setuid and setgid
// bit and removes ssh-keysign (N8), declares no VOLUME so a missing /data mount fails loudly,
// and starts mintmark serve (N23).
func TestDockerfile_FinalStage_N8(t *testing.T) {
	s := readFile(t, "Dockerfile")
	i := strings.Index(s, "\nFROM debian:")
	j := strings.Index(s, "\nFROM base AS release\n")
	if i < 0 || j < i {
		t.Fatal("no Debian base stage before the release stage")
	}
	final := s[i:j] // the shared base, which both images are (TestDockerfile_ReleaseTarget_M7)
	for _, want := range []string{
		"FROM debian:", "-slim@sha256:", "apt-get install -y --no-install-recommends openssh-client/trixie-backports openssh-common/trixie-backports",
		"systemd-standalone-sysusers",
		"rm -rf /var/lib/apt/lists/*", "--uid 65532", "USER 65532:65532",
		"rm -f /usr/lib/openssh/ssh-keysign", "find / -xdev -perm /6000 -type f -exec chmod a-s {} +",
		"install -d -o 65532 -g 65532 -m 0700 /data",
		`ENTRYPOINT ["/mintmark"]`, `CMD ["serve"]`,
		`HEALTHCHECK --interval=60s --timeout=5s --retries=3 --start-period=30s --start-interval=2s CMD ["/mintmark", "healthcheck"]`, // N15, no shell
	} {
		if !strings.Contains(final, want) {
			t.Errorf("final stage lacks %q", want)
		}
	}
	if strings.Contains(final, "USER root") || strings.Contains(final, "USER 0") {
		t.Error("the final stage runs as root")
	}
	if strings.Contains(final, "\nVOLUME") {
		t.Error("the final stage declares a VOLUME, so a missing /data mount would not fail")
	}
}

// TestRenovate_BaseImagesGrouped: Renovate raises the Dockerfile's bases as one grouped pull
// request with digests pinned (N10), and the golang image together with go.mod's toolchain
// directive (not its go directive, the minimum Go version), in rules after the base-image one so
// they win (Renovate applies later rules over earlier), so TestDockerfile_GoMatchesToolchain can
// hold on every update.
func TestRenovate_BaseImagesGrouped(t *testing.T) {
	var cfg struct {
		PackageRules []struct {
			MatchManagers []string `json:"matchManagers"`
			MatchDepNames []string `json:"matchDepNames"`
			MatchDepTypes []string `json:"matchDepTypes"`
			GroupName     string   `json:"groupName"`
			PinDigests    *bool    `json:"pinDigests"`
			Schedule      []string `json:"schedule"`
			MatchUpdate   []string `json:"matchUpdateTypes"`
			Automerge     *bool    `json:"automerge"`
		} `json:"packageRules"`
		Automerge *bool `json:"automerge"`
	}
	if err := json.Unmarshal([]byte(readFile(t, "renovate.json")), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Automerge == nil || *cfg.Automerge {
		t.Error("renovate.json does not turn automerge off by default")
	}
	bases, image, tool := -1, -1, -1
	imageGroup, toolGroup := "", ""
	var baseSchedule, toolSchedule []string
	for i, r := range cfg.PackageRules {
		if r.Automerge != nil && *r.Automerge {
			// Only digest-only bumps of the Dockerfile's bases merge automatically (N10).
			if !slices.Equal(r.MatchManagers, []string{"dockerfile"}) ||
				!slices.Equal(r.MatchUpdate, []string{"digest", "pinDigest"}) || len(r.MatchDepNames) != 0 {
				t.Errorf("rule %d automerges more than digest-only base image bumps", i)
			}
		}
		if slices.Contains(r.MatchManagers, "dockerfile") && r.GroupName != "" && r.PinDigests != nil && *r.PinDigests {
			bases, baseSchedule = i, r.Schedule
		}
		if slices.Contains(r.MatchDepNames, "go") {
			if !slices.Equal(r.MatchManagers, []string{"gomod"}) || !slices.Equal(r.MatchDepTypes, []string{"toolchain"}) {
				t.Error("a rule matching go is not limited to go.mod's toolchain directive")
			}
			tool, toolGroup, toolSchedule = i, r.GroupName, r.Schedule
		}
		if slices.Contains(r.MatchDepNames, "golang") {
			image, imageGroup = i, r.GroupName
		}
	}
	if bases < 0 {
		t.Error("renovate.json has no rule grouping the dockerfile bases with pinDigests")
	}
	if len(baseSchedule) != 1 || !slices.Equal(baseSchedule, toolSchedule) {
		t.Error("the base images and go.mod's toolchain are not on the same monthly schedule")
	}
	if image < 0 || tool < 0 || imageGroup == "" || imageGroup != toolGroup {
		t.Error("renovate.json does not group the golang image with go.mod's toolchain directive")
	}
	if bases >= 0 && (image < bases || tool < bases) {
		t.Error("a golang/go rule comes before the base-image rule, so it does not win")
	}
}
