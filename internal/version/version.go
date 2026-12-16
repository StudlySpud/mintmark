// Package version reports what a mintmark binary was built from (contracts/version.md of
// milestone 7). Release builds set Version, Commit and Date with -ldflags -X; any other build
// falls back to what Go itself recorded, and never invents a version.
package version

import (
	"runtime"
	"runtime/debug"
)

// Set by release builds:
//
//	-X github.com/StudlySpud/mintmark/internal/version.Version=v0.1.0
//	-X github.com/StudlySpud/mintmark/internal/version.Commit=<full commit>
//	-X github.com/StudlySpud/mintmark/internal/version.Date=<commit time, RFC 3339 UTC>
var (
	Version string
	Commit  string
	Date    string
)

// Info is the build's facts. Unknown facts read "unknown"; a build with no version is "devel".
type Info struct {
	Version  string `json:"version"`
	Commit   string `json:"commit"`
	Dirty    bool   `json:"dirty"`
	Date     string `json:"date"`
	Go       string `json:"go"`
	Platform string `json:"platform"`
}

// Get returns this binary's facts.
func Get() Info { return resolve(Version, Commit, Date, debug.ReadBuildInfo) }

func resolve(v, c, d string, read func() (*debug.BuildInfo, bool)) Info {
	in := Info{Version: "devel", Commit: "unknown", Date: "unknown",
		Go: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH}
	if v != "" {
		in.Version = v
		if c != "" {
			in.Commit = c
		}
		if d != "" {
			in.Date = d
		}
		return in
	}
	bi, ok := read()
	if !ok || bi == nil {
		return in
	}
	if mv := bi.Main.Version; mv != "" && mv != "(devel)" {
		in.Version = mv
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			if s.Value != "" {
				in.Commit = s.Value
			}
		case "vcs.time":
			if s.Value != "" {
				in.Date = s.Value
			}
		case "vcs.modified":
			in.Dirty = s.Value == "true"
		}
	}
	return in
}
