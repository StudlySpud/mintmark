package archtest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The Action's script (scripts/action-verify.sh, run by action.yml) is tested here with stand-ins
// for gh and cosign on PATH: gh "downloads" from a fixture release, and cosign accepts a bundle
// only when it is the fixture's signature over checksums.txt and the identity and issuer are the
// ones contracts/action.md pins. The script has no switch to skip a check; only the tools differ.

const fakeGH = `#!/usr/bin/env bash
# release download <tag> --repo R --dir D -p a -p b ...
[ "$1 $2" = "release download" ] || { echo "fake gh: unexpected $*" >&2; exit 64; }
for a in "$@"; do case "$a" in *"$FAKE_TOKEN_CANARY"*) echo "token passed as an argument" >&2; exit 65 ;; esac; done
[ "$GH_TOKEN" = "$FAKE_TOKEN_CANARY" ] || { echo "fake gh: GH_TOKEN not set from the token input" >&2; exit 66; }
tag=$3; shift 3
dir=. ; pats=()
while [ $# -gt 0 ]; do case "$1" in --repo) [ "$2" = StudlySpud/mintmark ] || exit 67; shift 2 ;; --dir) dir=$2; shift 2 ;; -p) pats+=("$2"); shift 2 ;; *) exit 68 ;; esac; done
[ -n "${FAKE_GH_DENY:-}" ] && { echo "HTTP 404: Not Found" >&2; exit 1; }
for p in "${pats[@]}"; do [ -f "$FAKE_RELEASE/$tag/$p" ] || { echo "no assets match the file pattern" >&2; exit 1; }; cp "$FAKE_RELEASE/$tag/$p" "$dir/"; done
`

const fakeCosign = `#!/usr/bin/env bash
# verify-blob FILE --bundle B --certificate-identity I --certificate-oidc-issuer O
[ "$1" = verify-blob ] || exit 64
file=$2; shift 2
while [ $# -gt 0 ]; do case "$1" in --bundle) b=$2 ;; --certificate-identity) id=$2 ;; --certificate-oidc-issuer) iss=$2 ;; *) exit 65 ;; esac; shift 2; done
[ "$iss" = https://token.actions.githubusercontent.com ] || { echo "wrong issuer $iss" >&2; exit 1; }
[ "$id" = "$FAKE_WANT_IDENTITY" ] || { echo "wrong identity $id" >&2; exit 1; }
[ "$(cat "$b")" = "signed:$(sha256sum "$file" | cut -d' ' -f1)" ] || { echo "signature does not verify" >&2; exit 1; }
`

type actionFixture struct {
	t       *testing.T
	release string // FAKE_RELEASE
	bin     string // directory with gh and cosign
	repo    string
	version string
}

func newActionFixture(t *testing.T) *actionFixture {
	t.Helper()
	if testing.Short() {
		t.Skip("builds a release binary")
	}
	f := &actionFixture{t: t, release: t.TempDir(), bin: t.TempDir(), version: "v0.9.9"}
	// git: the real one, after noting whether it was given the download token (it must not be).
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	gitWrap := "#!/usr/bin/env bash\n" +
		`if [ -n "${GH_TOKEN:-}${GITHUB_TOKEN:-}" ]; then echo token >> "$FAKE_RELEASE/git-saw-token"; fi` + "\n" +
		`exec "` + realGit + `" "$@"` + "\n"
	for name, body := range map[string]string{"gh": fakeGH, "cosign": fakeCosign, "git": gitWrap} {
		if err := os.WriteFile(filepath.Join(f.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A release: the binary built as the release builds it, in its archive, the checksums file
	// and the stand-in signature.
	dir := filepath.Join(f.release, f.version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "mintmark")
	build := exec.Command("go", "build", "-trimpath", "-ldflags",
		"-X github.com/StudlySpud/mintmark/internal/version.Version="+f.version, "-o", exe, "./cmd/mintmark")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	archive := fmt.Sprintf("mintmark_%s_linux_amd64.tar.gz", strings.TrimPrefix(f.version, "v"))
	writeTarGz(t, filepath.Join(dir, archive), exe)
	f.writeSums()
	// A full clone with a base branch, as actions/checkout leaves it with fetch-depth: 0.
	f.repo = t.TempDir()
	git(t, f.repo, "init", "-q", "-b", "main")
	git(t, f.repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "base")
	git(t, f.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
	return f
}

func (f *actionFixture) writeSums() {
	dir := filepath.Join(f.release, f.version)
	entries, _ := filepath.Glob(filepath.Join(dir, "*.tar.gz"))
	var sums bytes.Buffer
	for _, e := range entries {
		b, _ := os.ReadFile(e)
		h := sha256.Sum256(b)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), filepath.Base(e))
	}
	if err := os.WriteFile(filepath.Join(dir, "checksums.txt"), sums.Bytes(), 0o644); err != nil {
		f.t.Fatal(err)
	}
	h := sha256.Sum256(sums.Bytes())
	if err := os.WriteFile(filepath.Join(dir, "checksums.txt.sigstore.json"), []byte("signed:"+hex.EncodeToString(h[:])), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// run runs the script as action.yml does, with extra environment.
func (f *actionFixture) run(env ...string) (string, int) {
	f.t.Helper()
	script, err := filepath.Abs(filepath.Join(root, "scripts", "action-verify.sh"))
	if err != nil {
		f.t.Fatal(err)
	}
	cmd := exec.Command(script)
	cmd.Dir = f.repo
	tmp := f.t.TempDir()
	event := filepath.Join(tmp, "event.json")
	_ = os.WriteFile(event, []byte(`{"before":"`+strings.Repeat("0", 40)+`"}`), 0o644)
	cmd.Env = append(os.Environ(),
		"PATH="+f.bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_RELEASE="+f.release, "FAKE_TOKEN_CANARY=ghp_canaryTOKEN0123456789",
		"FAKE_WANT_IDENTITY=https://github.com/StudlySpud/mintmark/.github/workflows/release.yml@refs/tags/"+f.version,
		"MM_VERSION="+f.version, "MM_BASE=", "MM_PATH=.", "GH_TOKEN=ghp_canaryTOKEN0123456789",
		"GITHUB_EVENT_NAME=pull_request", "GITHUB_BASE_REF=main", "GITHUB_EVENT_PATH="+event,
		"GITHUB_REPOSITORY=example/infra", "RUNNER_OS=Linux", "RUNNER_ARCH=X64", "RUNNER_TEMP="+tmp,
		"GITHUB_OUTPUT="+filepath.Join(tmp, "output"))
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		f.t.Fatal(err)
	}
	if strings.Contains(string(out), "ghp_canaryTOKEN") {
		f.t.Errorf("the token appears in the output:\n%s", out)
	}
	return string(out), code
}

const ranVerify = "(signature and checksum checked): verify --base"

// US3 scenario 1: a good release runs verify against the pull request's base as a full ref, and
// verify's exit status is the step's.
func TestAction_FR007_GoodReleaseRunsVerify(t *testing.T) {
	f := newActionFixture(t)
	out, code := f.run()
	if !strings.Contains(out, ranVerify+" refs/remotes/origin/main") {
		t.Fatalf("verify did not run against refs/remotes/origin/main:\n%s", out)
	}
	if code != 2 { // this bare repository has no Mintmark setup: verify cannot run (exit 2)
		t.Errorf("exit %d, want verify's own 2:\n%s", code, out)
	}
	// The token is for the download only: neither verify nor any Git after the download sees it
	// (Phase 1 review L1).
	if _, err := os.Stat(filepath.Join(f.release, "git-saw-token")); err == nil {
		t.Error("git ran with the download token in its environment")
	}
	// A base given in full is used as given.
	out, _ = f.run("MM_BASE=refs/heads/main")
	if !strings.Contains(out, ranVerify+" refs/heads/main") {
		t.Errorf("base input not used:\n%s", out)
	}
}

// US3 scenario 3 and FR-007: nothing runs unless the signature and the checksum both hold.
func TestAction_FR007_RefusesTamperedRelease(t *testing.T) {
	cases := map[string]struct {
		tamper func(f *actionFixture)
		env    []string
		want   string
	}{
		"flipped byte": {tamper: func(f *actionFixture) {
			p := filepath.Join(f.release, f.version, "mintmark_0.9.9_linux_amd64.tar.gz")
			b, _ := os.ReadFile(p)
			b[len(b)/2] ^= 1
			_ = os.WriteFile(p, b, 0o644)
		}, want: "does not match checksums.txt"},
		"checksums edited after signing": {tamper: func(f *actionFixture) {
			p := filepath.Join(f.release, f.version, "checksums.txt")
			b, _ := os.ReadFile(p)
			_ = os.WriteFile(p, append(b, []byte(strings.Repeat("0", 64)+"  extra\n")...), 0o644)
		}, want: "is not signed by Mintmark's release workflow"},
		"another workflow's signature": {env: []string{"FAKE_WANT_IDENTITY=https://github.com/someone/fork/.github/workflows/release.yml@refs/tags/v0.9.9"},
			want: "is not signed by Mintmark's release workflow"},
		"missing bundle": {tamper: func(f *actionFixture) {
			_ = os.Remove(filepath.Join(f.release, f.version, "checksums.txt.sigstore.json"))
		}, want: "could not download Mintmark v0.9.9"},
		"no access":       {env: []string{"FAKE_GH_DENY=1"}, want: "pass a read-only token in the action's 'token' input"},
		"not a version":   {env: []string{"MM_VERSION=0.9.9"}, want: "version must be an exact release"},
		"short version":   {env: []string{"MM_VERSION=v0.9"}, want: "version must be an exact release"},
		"windows runner":  {env: []string{"RUNNER_OS=Windows"}, want: "use a Linux or macOS runner"},
		"short base":      {env: []string{"MM_BASE=main"}, want: "base must be a full ref"},
		"new branch push": {env: []string{"GITHUB_EVENT_NAME=push"}, want: "creates a new branch"},
		"unknown event":   {env: []string{"GITHUB_EVENT_NAME=schedule"}, want: "set the 'base' input"},
		"shallow checkout": {tamper: func(f *actionFixture) {
			shallow := t.TempDir()
			git(t, shallow, "clone", "-q", "--depth", "1", "file://"+f.repo, ".")
			f.repo = shallow
		}, want: "fetch-depth: 0"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newActionFixture(t)
			if c.tamper != nil {
				c.tamper(f)
			}
			out, code := f.run(c.env...)
			if code == 0 || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, want a refusal saying %q:\n%s", code, c.want, out)
			}
			if strings.Contains(out, ranVerify) && !strings.Contains(c.want, "base") && name != "shallow checkout" {
				t.Errorf("verify ran despite the refusal:\n%s", out)
			}
		})
	}
}

// action.yml runs the script with the inputs as environment variables, installs cosign with a
// pinned action and version, and defaults the token to the workflow's own.
func TestAction_FR007_ActionFile(t *testing.T) {
	a := readFile(t, "action.yml")
	for _, want := range []string{"using: composite", "sigstore/cosign-installer@", "cosign-release: v3.1.7",
		`"$GITHUB_ACTION_PATH/scripts/action-verify.sh"`, "MM_VERSION: ${{ inputs.version }}",
		"GH_TOKEN: ${{ inputs.token }}", "default: ${{ github.token }}"} {
		if !strings.Contains(a, want) {
			t.Errorf("action.yml lacks %q", want)
		}
	}
	if strings.Contains(a, "${{ inputs.") && strings.Contains(a, "run: |") {
		t.Error("action.yml interpolates inputs into a script: pass them as environment variables")
	}
}

func writeTarGz(t *testing.T, path, exe string) {
	t.Helper()
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "mintmark", Mode: 0o755, Size: int64(len(b))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(b); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}
