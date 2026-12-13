package operator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestLifecycle_US6_6_ReplacementOrder: scenario 6. Key A is replaced by key B in the documented
// order (product spec section 8): add B to the minter's data directory, a deploy host's pinned
// file and the repository; re-sign the policy, .sops.yaml and every seal with B; check; only then
// remove A everywhere. After every step policy check with the data directory's keys passes, and
// verify passes against the host's and the repository's keys, so nothing is ever left without a
// valid signature. Removing A first, by contrast, breaks policy check at once.
func TestLifecycle_US6_6_ReplacementOrder(t *testing.T) {
	r := newResumeRepo(t)
	a, b := r.op, testkit.NewOperatorKey(t)
	data := t.TempDir()
	host := filepath.Join(t.TempDir(), "operator_signers")
	repoSigners := r.Path(".mintmark/operator_signers")
	aEntry := strings.TrimSpace(string(r.ReadFile(".mintmark/operator_signers")))
	for _, f := range []string{filepath.Join(data, "operator_signers"), host} {
		if err := os.WriteFile(f, []byte(aEntry+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mm := func(step string, args ...string) {
		t.Helper()
		if res := testkit.Run(t, r.Dir, args...); res.Code != 0 {
			t.Fatalf("%s: mintmark %s: exit %d\n%s%s", step, strings.Join(args, " "), res.Code, res.Stdout, res.Stderr)
		}
	}
	check := func(step string) {
		t.Helper()
		if res := testkit.Run(t, r.Dir, "policy", "check", "--data-dir", data); res.Code != 0 {
			t.Fatalf("after %s: policy check --data-dir fails:\n%s%s", step, res.Stdout, res.Stderr)
		}
		for _, args := range [][]string{nil, {"--operator-signers", host}} {
			if v := testkit.Verify(t, r.Dir, args...); v.Code != 0 {
				t.Fatalf("after %s: verify %v fails:\n%s%s", step, args, v.Stdout, v.Stderr)
			}
		}
	}
	check("setup")

	// Removing A first would leave the minter's policy unsigned by any key it trusts.
	premature := t.TempDir()
	if err := os.WriteFile(filepath.Join(premature, "operator_signers"), []byte(testkit.OperatorSigner(b.PublicKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := testkit.Run(t, r.Dir, "policy", "check", "--data-dir", premature); res.Code == 0 {
		t.Fatalf("policy check passes with A removed before re-signing:\n%s", res.Stdout)
	}

	// 1. Add B in all three places.
	mm("add B to the minter", "operator-key", "add", "--data-dir", data, "--name", "alice", b.PublicKey)
	check("adding B to the minter")
	mm("add B to the host", "trust", "add-operator", "--out", host, "--name", "alice", "--yes", b.PublicKey)
	check("adding B to the host")
	mm("add B to the repository", "trust", "add-operator", "--out", repoSigners, "--name", "alice", "--yes", b.PublicKey)
	check("adding B to the repository")

	// 2. Re-sign everything with B.
	mm("re-sign the policy and .sops.yaml", "sign", "--repo", r.Dir, "--key", b.Private, "--yes", r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml"))
	check("re-signing the policy and .sops.yaml")
	mm("re-sign every seal", "sign", "--repo", r.Dir, "--key", b.Private, "--yes", "--all-seals")
	check("re-signing every seal")
	if v := testkit.Verify(t, r.Dir, "--signed-by", a.Fingerprint(t)); !strings.Contains(string(v.Stdout), "Nothing in this repository is signed by") {
		t.Fatalf("A still signed something:\n%s", v.Stdout)
	}

	// 3. Only then remove A everywhere.
	mm("remove A from the minter", "operator-key", "remove", "--data-dir", data, a.Fingerprint(t))
	check("removing A from the minter")
	bOnly := func(f string) {
		t.Helper()
		var keep []string
		for _, l := range strings.Split(strings.TrimSpace(readFile(t, f)), "\n") {
			if !strings.Contains(l, strings.Fields(a.PublicKey)[1]) {
				keep = append(keep, l)
			}
		}
		if err := os.WriteFile(f, []byte(strings.Join(keep, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bOnly(host)
	check("removing A from the host")
	bOnly(repoSigners)
	check("removing A from the repository")
}

func readFile(t *testing.T, f string) string {
	t.Helper()
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
