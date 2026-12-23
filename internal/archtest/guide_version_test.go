package archtest

import (
	"regexp"
	"testing"
)

// TestDocs_GuidesPinOneVersion: the install guides all download the same version, so raising one
// and forgetting another fails here. scripts/release-notes.sh refuses to release any other version.
func TestDocs_GuidesPinOneVersion(t *testing.T) {
	want := ""
	for file, pattern := range map[string]string{
		"docs/install/workstation.md": `(?m)^VERSION=(\S+)`,
		"docs/install/ci.md":          `(?m)^VERSION=(\S+)`,
		"docs/install/agent.md":       `(?m)^VERSION=(\S+)`,
		"docs/getting-started.md":     `--branch v(\S+)`,
	} {
		got := regexp.MustCompile(pattern).FindStringSubmatch(readFile(t, file))
		if got == nil {
			t.Errorf("%s pins no version", file)
			continue
		}
		if want == "" {
			want = got[1]
		}
		if got[1] != want {
			t.Errorf("%s pins %s, another guide pins %s", file, got[1], want)
		}
	}
	// The cosign the agent guide installs is the pinned one, with its checksums.
	tools, agent := readFile(t, "scripts/install-tools.sh"), readFile(t, "docs/install/agent.md")
	for _, p := range [][2]string{
		{`(?m)^COSIGN_VERSION=(\S+)`, `(?m)^COSIGN=(\S+)`},
		{`(?m)^COSIGN_SHA256_LINUX_AMD64=(\S+)`, `(?m)^amd64\) sum=(\S+)`},
		{`(?m)^COSIGN_SHA256_LINUX_ARM64=(\S+)`, `(?m)^arm64\) sum=(\S+)`},
	} {
		want, got := regexp.MustCompile(p[0]).FindStringSubmatch(tools), regexp.MustCompile(p[1]).FindStringSubmatch(agent)
		if want == nil || got == nil || want[1] != got[1] {
			t.Errorf("docs/install/agent.md: %v, scripts/install-tools.sh: %v", got, want)
		}
	}
}
