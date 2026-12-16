package version

import (
	"runtime/debug"
	"testing"
)

func info(mainVersion string, settings ...string) func() (*debug.BuildInfo, bool) {
	return func() (*debug.BuildInfo, bool) {
		bi := &debug.BuildInfo{Main: debug.Module{Path: "github.com/StudlySpud/mintmark", Version: mainVersion}}
		for i := 0; i+1 < len(settings); i += 2 {
			bi.Settings = append(bi.Settings, debug.BuildSetting{Key: settings[i], Value: settings[i+1]})
		}
		return bi, true
	}
}

// FR-001, contracts/version.md: a release build reports exactly what the release injected.
func TestVersion_FR001_ReleaseBuild(t *testing.T) {
	got := resolve("v0.1.0", "4f3c2a1e9b0d8c7f6a5e4d3c2b1a09f8e7d6c5b4", "2026-12-20T03:14:15Z", info("(devel)", "vcs.revision", "ffff", "vcs.modified", "true"))
	if got.Version != "v0.1.0" || got.Commit != "4f3c2a1e9b0d8c7f6a5e4d3c2b1a09f8e7d6c5b4" || got.Date != "2026-12-20T03:14:15Z" || got.Dirty {
		t.Fatalf("release build: %+v", got)
	}
}

// US2 scenario 2: go install ...@v0.1.0 records the module version; Go records no commit for a
// module install, so the commit is unknown rather than invented.
func TestVersion_FR001_GoInstall(t *testing.T) {
	got := resolve("", "", "", info("v0.1.0"))
	if got.Version != "v0.1.0" || got.Commit != "unknown" || got.Date != "unknown" {
		t.Fatalf("go install: %+v", got)
	}
}

// US2 scenario 3: a local build reports Go's own VCS facts, never a made-up number.
func TestVersion_FR001_DevelBuild(t *testing.T) {
	got := resolve("", "", "", info("(devel)", "vcs.revision", "abc123", "vcs.time", "2026-12-16T09:00:00Z", "vcs.modified", "true"))
	if got.Version != "devel" || got.Commit != "abc123" || !got.Dirty || got.Date != "2026-12-16T09:00:00Z" {
		t.Fatalf("devel build: %+v", got)
	}
	got = resolve("", "", "", info(""))
	if got.Version != "devel" || got.Commit != "unknown" || got.Date != "unknown" {
		t.Fatalf("no build info facts: %+v", got)
	}
	got = resolve("", "", "", func() (*debug.BuildInfo, bool) { return nil, false })
	if got.Version != "devel" || got.Commit != "unknown" {
		t.Fatalf("no build info at all: %+v", got)
	}
}

// A pseudo-version Go stamps from the checkout (Go 1.24 and later) is reported as Go gave it.
func TestVersion_FR001_PseudoVersion(t *testing.T) {
	pv := "v0.0.0-20261216090000-abcdef123456+dirty"
	got := resolve("", "", "", info(pv, "vcs.revision", "abcdef1234567890", "vcs.modified", "true"))
	if got.Version != pv || got.Commit != "abcdef1234567890" || !got.Dirty {
		t.Fatalf("pseudo-version: %+v", got)
	}
}

func TestVersion_Platform(t *testing.T) {
	got := Get()
	if got.Go == "" || got.Platform == "" {
		t.Fatalf("go and platform must be set: %+v", got)
	}
}
