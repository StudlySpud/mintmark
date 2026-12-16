package verify

import (
	"os"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// fixture is a repository with one host, two post-quantum recipients, and one minter.
type fixture struct {
	t      testing.TB
	r      *testkit.Repo
	key    string // the minter's SSH signing key (path)
	pub    string
	ageKey string // an age identity file for recipient 0, for re-keying
	rcpts  []string
}

const host1 = "hosts/app-host-01/secrets/myapp/"

func newFixture(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{t: t, r: testkit.NewRepo(t)}
	k, r1 := testkit.NewAgeKey(t, true)
	_, r2 := testkit.NewAgeKey(t, true)
	f.ageKey, f.rcpts = k, []string{r1, r2}
	f.key, f.pub = testkit.NewSigningKey(t)
	f.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.rcpts})
	f.r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", f.pub))
	return f
}

// mint encrypts NAME to host1 and writes its receipt.
func (f *fixture) mint(name string, fields testkit.Fields) string {
	f.t.Helper()
	p := host1 + name + ".env.sops"
	testkit.Encrypt(f.t, f.r, p, name, testkit.Canary(name))
	f.receipt(p, fields)
	return p
}

// receipt writes a receipt for the file at p as it is now.
func (f *fixture) receipt(p string, fields testkit.Fields) {
	f.t.Helper()
	testkit.Mint(f.t, f.r, p, f.key, fields)
}

// edit rewrites the file at p.
func (f *fixture) edit(p string, fn func(string) string) {
	f.t.Helper()
	f.r.WriteFile(p, []byte(fn(string(f.r.ReadFile(p)))))
}

func (f *fixture) remove(p string) {
	f.t.Helper()
	if err := os.Remove(f.r.Path(p)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) verify(args ...string) testkit.Result {
	f.t.Helper()
	if stagedMode {
		args = stagedArgs(f.t, f.r, args)
	}
	return testkit.Verify(f.t, f.r.Dir, args...)
}

// stagedMode makes f.verify stage every change (git add -A) and run verify --staged, so that a
// test written for the working tree checks the index path too (issue #11, staged_test.go).
var stagedMode bool

// stagedArgs stages the fixture's working tree and adds --staged to args. A run narrowed to paths,
// or listing --signed-by, has no staged form: the test is skipped.
func stagedArgs(t testing.TB, r *testkit.Repo, args []string) []string {
	t.Helper()
	takesValue := map[string]bool{"--base": true, "--repository": true, "--allowed-signers": true,
		"--operator-signers": true, "--policy": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--signed-by" || a == "--repo" || a == "--":
			t.Skipf("%s has no staged form", a)
		case takesValue[a]:
			i++
		case !strings.HasPrefix(a, "-"):
			t.Skipf("narrowed to %s: --staged takes no paths", a)
		}
	}
	r.Git("add", "-A")
	return append([]string{"--staged"}, args...)
}

// replaceLine replaces the line starting with prefix.
func replaceLine(s, prefix, line string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, prefix) {
			l = line
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// valueOf returns the value of key in a dotenv file.
func valueOf(s, key string) string {
	for _, l := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && k == key {
			return v
		}
	}
	return ""
}
