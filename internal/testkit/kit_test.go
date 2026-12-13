package testkit

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// runKit runs examples/local/setup.sh with args, with the built mintmark first on PATH and HOME
// set to home, and returns its combined output and whether it succeeded.
func runKit(t *testing.T, home string, args ...string) (string, bool) {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	script := filepath.Join(filepath.Dir(file), "..", "..", "examples", "local", "setup.sh")
	cmd := exec.Command(script, args...)
	cmd.Env = toolEnv([]string{"HOME=" + home, "PATH=" + filepath.Dir(Binary(t)) + string(os.PathListSeparator) + os.Getenv("PATH")})
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// tree lists every path under dir with its size and mode, to show nothing else changed.
func listing(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		b.WriteString(rel + " " + fi.Mode().String() + "\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestKit_US7_1_Setup: scenarios 1 and 2. The script makes the kit in one directory, outside any
// repository: verify passes in its repository and policy check passes with the data directory's
// keys; a second run refuses and changes nothing; --fresh starts again; nothing outside the
// directory is written.
func TestKit_US7_1_Setup(t *testing.T) {
	RequireAgeKeygen(t)
	parent, home := t.TempDir(), t.TempDir()
	dir := filepath.Join(parent, "kit")
	homeBefore := listing(t, home)

	out, ok := runKit(t, home, dir)
	if !ok {
		t.Fatalf("setup.sh failed:\n%s", out)
	}
	CheckNoLeak(t, []byte(out), nil)
	repo := filepath.Join(dir, "repo")
	for _, f := range []string{".mintmark-local-kit", "env.sh", "data/operator_signers",
		"keys/operator", "keys/operator.pub", "keys/minter-signing.pub", "keys/master.age",
		"hosts/app-host-01/operator_signers", "repo/.mintmark/policy.yaml.sig", "repo/.sops.yaml.sig",
		"repo/.mintmark/allowed_signers", "repo/.mintmark/operator_signers", "repo/.gitignore", "repo/.gitattributes",
		"repo/hosts/app-host-01/.env.sops.seal", "repo/hosts/app-host-02/.env.sops.seal", "repo/hosts/lab-host/.env.sops.seal"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, "keys")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("keys/ mode %v, want 0700", fi.Mode().Perm())
	}
	if res := Verify(t, repo); res.Code != 0 {
		t.Errorf("verify in the kit's repository: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	res := Run(t, repo, "policy", "check", "--data-dir", filepath.Join(dir, "data"))
	if res.Code != 0 || !strings.Contains(string(res.Stdout), "policy.yaml.sig: valid") || !strings.Contains(string(res.Stdout), "0 errors, 0 warnings") {
		t.Errorf("policy check --data-dir: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	if st := string(run(t, repo, nil, nil, "git", "status", "--porcelain")); st != "" {
		t.Errorf("the kit's repository is not committed:\n%s", st)
	}
	if n := strings.Count(string(run(t, repo, nil, nil, "git", "log", "--oneline")), "\n"); n != 1 {
		t.Errorf("%d commits, want 1", n)
	}
	for _, p := range []string{".mint", ".mint.sig"} { // no receipt: the minter makes those
		if matches, _ := filepath.Glob(filepath.Join(repo, "hosts", "*", "*"+p)); len(matches) > 0 {
			t.Errorf("the kit made a receipt: %v", matches)
		}
	}

	// A second run refuses and changes nothing.
	before := listing(t, dir)
	if out, ok := runKit(t, home, dir); ok || !strings.Contains(out, "already holds a test kit") {
		t.Errorf("second run: ok=%v\n%s", ok, out)
	}
	if listing(t, dir) != before {
		t.Error("a refused second run changed the kit")
	}

	// --fresh starts again, with new keys.
	oldKey, _ := os.ReadFile(filepath.Join(dir, "keys", "operator.pub"))
	if out, ok := runKit(t, home, "--fresh", dir); !ok {
		t.Fatalf("--fresh failed:\n%s", out)
	}
	if newKey, _ := os.ReadFile(filepath.Join(dir, "keys", "operator.pub")); string(newKey) == string(oldKey) {
		t.Error("--fresh kept the old operator key")
	}
	if res := Verify(t, repo); res.Code != 0 {
		t.Errorf("verify after --fresh: exit %d\n%s", res.Code, res.Stdout)
	}

	// Nothing outside the directory.
	if entries, _ := os.ReadDir(parent); len(entries) != 1 {
		t.Errorf("the parent holds %d entries, want only the kit", len(entries))
	}
	if listing(t, home) != homeBefore {
		t.Errorf("HOME changed:\n%s", listing(t, home))
	}
}

// TestKit_US7_2_Refusals: a directory inside a repository, or one that holds something other than
// a kit, is refused, even with --fresh, and left as it was.
func TestKit_US7_2_Refusals(t *testing.T) {
	RequireAgeKeygen(t)
	home := t.TempDir()
	r := NewRepo(t)
	if out, ok := runKit(t, home, filepath.Join(r.Dir, "kit")); ok || !strings.Contains(out, "inside a Git checkout") {
		t.Errorf("inside a repository: ok=%v\n%s", ok, out)
	}
	if _, err := os.Stat(filepath.Join(r.Dir, "kit")); err == nil {
		t.Error("wrote inside the repository")
	}

	other := filepath.Join(t.TempDir(), "notes")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "keep.txt"), []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, ok := runKit(t, home, "--fresh", other); ok || !strings.Contains(out, "not a test kit") {
		t.Errorf("a directory that is not a kit: ok=%v\n%s", ok, out)
	}
	if _, err := os.Stat(filepath.Join(other, "keep.txt")); err != nil {
		t.Error("--fresh deleted a directory that was not a kit")
	}
}
