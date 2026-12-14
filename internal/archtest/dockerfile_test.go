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
	if len(ms) < 3 {
		t.Fatalf("found %d FROM lines, want the three stages of research R9", len(ms))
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

// TestDockerfile_FinalStage_N8: the final stage is distroless and non-root, holds ssh-keygen
// (invariant 2: the minter signs through it) and starts mintmark serve (N23).
func TestDockerfile_FinalStage_N8(t *testing.T) {
	s := readFile(t, "Dockerfile")
	i := strings.LastIndex(s, "\nFROM ")
	if i < 0 {
		t.Fatal("no FROM")
	}
	final := s[i:]
	for _, want := range []string{
		"gcr.io/distroless/", ":nonroot@", "USER 65532:65532", "COPY --from=sshkeygen /out/ /",
		`ENTRYPOINT ["/mintmark"]`, `CMD ["serve"]`,
	} {
		if !strings.Contains(final, want) {
			t.Errorf("final stage lacks %q", want)
		}
	}
	if !strings.Contains(s, "cp /usr/bin/ssh-keygen /out/usr/bin/") {
		t.Error("the sshkeygen stage does not copy ssh-keygen into /out")
	}
	if strings.Contains(final, "RUN ") {
		t.Error("the final stage runs a command: it has no shell to run one with")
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
