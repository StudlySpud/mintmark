package testkit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Repo is a temporary Git repository laid out like an infrastructure repository.
type Repo struct {
	t   testing.TB
	Dir string

	policySerial uint64 // the last serial WritePolicy gave a policy

	// Date, when set, is the author and committer date of every commit Git makes here, such as
	// "2026-12-10T00:00:00Z": for tests that compare commit dates with a time.
	Date string
}

// NewRepo makes an empty Git repository on branch main in a temporary directory.
func NewRepo(t testing.TB) *Repo {
	t.Helper()
	RequireTools(t)
	r := &Repo{t: t, Dir: t.TempDir()}
	r.Git("init", "-q", "-b", "main")
	r.Git("config", "commit.gpgsign", "false")
	return r
}

// Path returns the absolute path of a repository-relative path.
func (r *Repo) Path(rel string) string {
	return filepath.Join(r.Dir, filepath.FromSlash(rel))
}

// WriteFile writes data to a repository-relative path, making directories as needed.
func (r *Repo) WriteFile(rel string, data []byte) {
	r.t.Helper()
	p := r.Path(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// ReadFile returns the bytes at a repository-relative path.
func (r *Repo) ReadFile(rel string) []byte {
	r.t.Helper()
	b, err := os.ReadFile(r.Path(rel))
	if err != nil {
		r.t.Fatal(err)
	}
	return b
}

// Rule is one .sops.yaml creation rule: files whose path matches PathRegex are encrypted to
// the age recipients in Age. Extra holds further rule lines, such as "encrypted_regex: ^X$".
type Rule struct {
	PathRegex string
	Age       []string
	Extra     []string
}

// WriteSopsYAML writes .sops.yaml with the given creation rules, in order.
func (r *Repo) WriteSopsYAML(rules ...Rule) {
	r.t.Helper()
	var b strings.Builder
	b.WriteString("creation_rules:\n")
	for _, rule := range rules {
		b.WriteString("  - path_regex: '" + rule.PathRegex + "'\n")
		b.WriteString("    age: '" + strings.Join(rule.Age, ",") + "'\n")
		for _, line := range rule.Extra {
			b.WriteString("    " + line + "\n")
		}
	}
	r.WriteFile(".sops.yaml", []byte(b.String()))
}

// WriteAllowedSigners writes .mintmark/allowed_signers with one entry per line.
func (r *Repo) WriteAllowedSigners(entries ...string) {
	r.t.Helper()
	r.WriteFile(".mintmark/allowed_signers", []byte(strings.Join(entries, "\n")+"\n"))
}

// Commit stages everything and commits it.
func (r *Repo) Commit(msg string) {
	r.t.Helper()
	r.Git("add", "-A")
	r.Git("commit", "-q", "--allow-empty", "-m", msg)
}

// Branch creates a branch at HEAD and checks it out.
func (r *Repo) Branch(name string) {
	r.t.Helper()
	r.Git("checkout", "-q", "-b", name)
}

// Checkout checks out a ref.
func (r *Repo) Checkout(ref string) {
	r.t.Helper()
	r.Git("checkout", "-q", ref)
}

// Mv moves a file with git mv, making the destination directory as needed.
func (r *Repo) Mv(from, to string) {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Dir(r.Path(to)), 0o755); err != nil {
		r.t.Fatal(err)
	}
	r.Git("mv", from, to)
}

// Git runs git in the repository and returns its trimmed standard output.
func (r *Repo) Git(args ...string) string {
	r.t.Helper()
	var env []string
	if r.Date != "" {
		env = []string{"GIT_AUTHOR_DATE=" + r.Date, "GIT_COMMITTER_DATE=" + r.Date}
	}
	return strings.TrimSpace(string(run(r.t, r.Dir, env, nil, "git", args...)))
}
