// Package testkit builds the throwaway keys, repositories, secret files and receipts that
// Mintmark's tests run against, using the real tools: the pinned sops, ssh-keygen and git.
//
// Nothing here is used by product code. Only this package touches a private key, and only to
// write a throwaway age identity to a temporary file for sops (research R12).
package testkit

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// SopsVersion is the sops version the tests are written against (scripts/install-tools.sh).
const SopsVersion = "3.13.3"

var (
	toolsOnce sync.Once
	toolsErr  string
)

// RequireTools fails the test, rather than skipping it, unless sops, ssh-keygen, ssh-agent,
// ssh-add, script (util-linux) and git are on PATH and sops is the pinned version: a skipped
// test would hide a broken promise.
func RequireTools(t testing.TB) {
	t.Helper()
	toolsOnce.Do(func() { toolsErr = checkTools() })
	if toolsErr != "" {
		t.Fatalf("%s: run scripts/install-tools.sh", toolsErr)
	}
}

func checkTools() string {
	for _, name := range []string{"sops", "ssh-keygen", "ssh-agent", "ssh-add", "script", "git"} {
		if _, err := exec.LookPath(name); err != nil {
			return name + " is not on PATH"
		}
	}
	cmd := exec.Command("sops", "--version", "--disable-version-check")
	cmd.Env = toolEnv(nil)
	out, err := cmd.Output()
	if err != nil {
		return "sops --version failed: " + err.Error()
	}
	if got := strings.TrimSpace(string(out)); got != "sops "+SopsVersion {
		return "sops is " + got + ", tests need sops " + SopsVersion
	}
	return ""
}

// AgeKeygenMinVersion is the oldest age-keygen the local test kit accepts: the first that makes
// post-quantum keys by default (research R14).
const AgeKeygenMinVersion = "1.4.0"

var (
	ageOnce sync.Once
	ageErr  string
)

// RequireAgeKeygen fails the test unless age-keygen AgeKeygenMinVersion or later is on PATH. Only
// the local test kit's test needs it; the other tests make age keys with the age library.
func RequireAgeKeygen(t testing.TB) {
	t.Helper()
	RequireTools(t)
	ageOnce.Do(func() { ageErr = checkAgeKeygen() })
	if ageErr != "" {
		t.Fatalf("%s: run scripts/install-tools.sh", ageErr)
	}
}

func checkAgeKeygen() string {
	if _, err := exec.LookPath("age-keygen"); err != nil {
		return "age-keygen is not on PATH"
	}
	out, err := exec.Command("age-keygen", "--version").Output()
	if err != nil {
		return "age-keygen --version failed: " + err.Error()
	}
	got := strings.TrimSpace(string(out))
	if !versionAtLeast(strings.TrimPrefix(got, "v"), AgeKeygenMinVersion) {
		return "age-keygen is " + got + ", the test kit needs " + AgeKeygenMinVersion + " or later"
	}
	return ""
}

// versionAtLeast compares dotted decimal versions; anything that is not one is never enough.
func versionAtLeast(got, min string) bool {
	g, m := strings.Split(got, "."), strings.Split(min, ".")
	if len(g) != len(m) {
		return false
	}
	for i := range m {
		gi, err1 := strconv.Atoi(g[i])
		mi, err2 := strconv.Atoi(m[i])
		if err1 != nil || err2 != nil {
			return false
		}
		if gi != mi {
			return gi > mi
		}
	}
	return true
}

// toolEnv is the environment for every tool the test kit runs: the caller's, without anything
// that would make sops or git use the developer's own keys or settings, plus extra.
func toolEnv(extra []string) []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "SOPS_") || strings.HasPrefix(name, "GIT_") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_AUTHOR_NAME=Mintmark Test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Mintmark Test", "GIT_COMMITTER_EMAIL=test@example.com",
	)
	return append(env, extra...)
}

// run runs a tool in dir and fails the test, with its output, if it fails.
func run(t testing.TB, dir string, env []string, stdin []byte, name string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = toolEnv(env)
	if stdin != nil {
		cmd.Stdin = strings.NewReader(string(stdin))
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, stderr.String())
	}
	return out
}
