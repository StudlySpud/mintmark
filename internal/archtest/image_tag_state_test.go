package archtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// scripts/image-tag-state.sh, with stand-ins for docker and gh: "absent" only when the registry
// says not found, or refuses and GitHub says the package was never published; any other error
// fails, so the release's version-reuse checks fail closed (Phase 1 review M2).
func TestImageTagState_FailsClosed(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(root, "scripts", "image-tag-state.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, dockerErr, ghErr, pkgAPI string
		dockerOK                       bool
		want                           string // "present", "absent", or "" for a failure
	}{
		{name: "tag exists", dockerOK: true, want: "present"},
		{name: "tag not found", dockerErr: "ERROR: ghcr.io/o/i:v1.0.0: not found", want: "absent"},
		{name: "manifest unknown", dockerErr: "ERROR: manifest unknown", want: "absent"},
		{name: "outage", dockerErr: "ERROR: unexpected status 503 Service Unavailable"},
		{name: "rate limit", dockerErr: "ERROR: toomanyrequests: rate limit"},
		{name: "refused, no package API", dockerErr: "ERROR: denied: requested access to the resource is denied"},
		{name: "refused, package never published", dockerErr: "ERROR: failed to authorize: 403 Forbidden",
			ghErr: "gh: Not Found (HTTP 404)", pkgAPI: "users/o/packages/container/i", want: "absent"},
		{name: "refused, package exists", dockerErr: "ERROR: denied", pkgAPI: "users/o/packages/container/i"},
		{name: "refused, package API errors", dockerErr: "ERROR: denied",
			ghErr: "gh: Server Error (HTTP 502)", pkgAPI: "users/o/packages/container/i"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bin := t.TempDir()
			docker := "#!/usr/bin/env bash\n"
			if !c.dockerOK {
				docker += "echo '" + c.dockerErr + "' >&2\nexit 1\n"
			}
			gh := "#!/usr/bin/env bash\n"
			if c.ghErr != "" {
				gh += "echo '" + c.ghErr + "' >&2\nexit 1\n"
			}
			for n, b := range map[string]string{"docker": docker, "gh": gh} {
				if err := os.WriteFile(filepath.Join(bin, n), []byte(b), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(script, "ghcr.io/o/i:v1.0.0")
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"PACKAGE_API="+c.pkgAPI)
			var stdout strings.Builder
			cmd.Stdout = &stdout
			err := cmd.Run()
			got := strings.TrimSpace(stdout.String())
			if c.want == "" {
				if err == nil || got != "" {
					t.Errorf("want a failure, got %q (err %v)", got, err)
				}
			} else if err != nil || got != c.want {
				t.Errorf("got %q (err %v), want %q", got, err, c.want)
			}
		})
	}
}
