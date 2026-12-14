package archtest

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestDockerfile_BasesPinned_N10: every FROM names a tag and a full sha256 digest, so a build is
// reproducible and a base changes only through a reviewed pull request (N10, research R9).
func TestDockerfile_BasesPinned_N10(t *testing.T) {
	from := regexp.MustCompile(`(?m)^FROM\s+(\S+)`)
	pinned := regexp.MustCompile(`^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)
	ms := from.FindAllStringSubmatch(readFile(t, "Dockerfile"), -1)
	if len(ms) < 2 {
		t.Fatalf("found %d FROM lines, want the two stages of research R9", len(ms))
	}
	for _, m := range ms {
		if !pinned.MatchString(m[1]) {
			t.Errorf("FROM %s is not pinned by tag and sha256 digest", m[1])
		}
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
// openssh-client package (invariant 2: the minter signs through it; research R9), runs as the
// non-root user 65532, which exists so ssh-keygen can look it up, keeps /data as its writable
// volume, and starts mintmark serve (N23).
func TestDockerfile_FinalStage_N8(t *testing.T) {
	s := readFile(t, "Dockerfile")
	i := strings.LastIndex(s, "\nFROM ")
	if i < 0 {
		t.Fatal("no FROM")
	}
	final := s[i:]
	for _, want := range []string{
		"FROM debian:", "-slim@sha256:", "apt-get install -y --no-install-recommends openssh-client",
		"rm -rf /var/lib/apt/lists/*", "--uid 65532", "USER 65532:65532", `VOLUME ["/data"]`,
		`ENTRYPOINT ["/mintmark"]`, `CMD ["serve"]`,
	} {
		if !strings.Contains(final, want) {
			t.Errorf("final stage lacks %q", want)
		}
	}
	if strings.Contains(final, "USER root") || strings.Contains(final, "USER 0") {
		t.Error("the final stage runs as root")
	}
}

// TestRenovate_BaseImagesGrouped: Renovate raises the Dockerfile's bases as one grouped pull
// request with digests pinned (N10), and the golang image together with go.mod's toolchain, in
// a rule after the base-image one so it wins (Renovate applies later rules over earlier), so
// TestDockerfile_GoMatchesToolchain can hold on every update.
func TestRenovate_BaseImagesGrouped(t *testing.T) {
	var cfg struct {
		PackageRules []struct {
			MatchManagers []string `json:"matchManagers"`
			MatchDepNames []string `json:"matchDepNames"`
			GroupName     string   `json:"groupName"`
			PinDigests    *bool    `json:"pinDigests"`
		} `json:"packageRules"`
	}
	if err := json.Unmarshal([]byte(readFile(t, "renovate.json")), &cfg); err != nil {
		t.Fatal(err)
	}
	bases, gotool := -1, -1
	for i, r := range cfg.PackageRules {
		if slices.Contains(r.MatchManagers, "dockerfile") && r.GroupName != "" && r.PinDigests != nil && *r.PinDigests {
			bases = i
		}
		if slices.Contains(r.MatchDepNames, "golang") && slices.Contains(r.MatchDepNames, "go") && r.GroupName != "" {
			gotool = i
		}
	}
	if bases < 0 {
		t.Error("renovate.json has no rule grouping the dockerfile bases with pinDigests")
	}
	if gotool < 0 {
		t.Error("renovate.json does not group the golang image with go.mod's Go toolchain")
	}
	if bases >= 0 && gotool >= 0 && gotool < bases {
		t.Error("the golang/go rule comes before the base-image rule, so it does not win")
	}
}
