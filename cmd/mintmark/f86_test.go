package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

var (
	serialLine = regexp.MustCompile(`(?m)^serial: (\d+)`)
	hashLine   = regexp.MustCompile(`(?m)^sops_config_sha256: ([0-9a-f]{64})`)
)

// f86Keys reads the policy's serial and sops_config_sha256.
func f86Keys(t *testing.T, policy string) (uint64, string) {
	t.Helper()
	s, h := serialLine.FindStringSubmatch(policy), hashLine.FindStringSubmatch(policy)
	if s == nil || h == nil {
		t.Fatalf("policy lacks serial or sops_config_sha256:\n%s", policy)
	}
	n, err := strconv.ParseUint(s[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n, h[1]
}

// withoutF86 is the policy with its serial and sops_config_sha256 lines removed.
func withoutF86(policy string) string {
	return hashLine.ReplaceAllString(serialLine.ReplaceAllString(policy, ""), "")
}

func sha(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// TestSign_F86_SetsSerialAndHash: US5 scenario 1. sign sets the policy's serial to the next one
// and sops_config_sha256 to the hash of the .sops.yaml it signs, keeps every other byte and the
// comments on those lines, and its plan names both; a policy without a serial starts at 1.
func TestSign_F86_SetsSerialAndHash(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	r := aliceRepo(t, k)
	t.Setenv("MINTMARK_POLICY", "")
	policy := string(r.ReadFile(".mintmark/policy.yaml"))
	policy = serialLine.ReplaceAllString(policy, "$0 # bumped by mintmark sign")
	policy += "# trailing note, kept\n"
	r.WriteFile(".mintmark/policy.yaml", []byte(policy))
	r.WriteFile(".sops.yaml", append(r.ReadFile(".sops.yaml"), "# a changed .sops.yaml\n"...))
	before, _ := f86Keys(t, policy)

	res := mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes", r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml"))
	wantCode(t, res, exitOK, "sign")
	after := string(r.ReadFile(".mintmark/policy.yaml"))
	serial, hash := f86Keys(t, after)
	if serial != before+1 {
		t.Errorf("serial %d, want %d", serial, before+1)
	}
	if want := sha(r.ReadFile(".sops.yaml")); hash != want {
		t.Errorf("sops_config_sha256 %s, want %s", hash, want)
	}
	if withoutF86(after) != withoutF86(policy) {
		t.Errorf("sign changed more than the two lines:\n--- before\n%s--- after\n%s", policy, after)
	}
	if !strings.Contains(after, "# bumped by mintmark sign") {
		t.Error("the serial line's comment was dropped")
	}
	wantOut(t, res, "sign", "update", "serial "+strconv.FormatUint(before, 10)+" -> "+strconv.FormatUint(before+1, 10),
		"sops_config_sha256 "+hash, "wrote .mintmark/policy.yaml (serial "+strconv.FormatUint(before+1, 10)+")")
	if err := sshVerify(t, k.PublicKey, "alice", testkit.NSPolicy, r.Path(".mintmark/policy.yaml"), r.Path(".mintmark/policy.yaml.sig")); err != nil {
		t.Errorf("the signature is not over the stamped policy: %v", err)
	}
	wantCode(t, mm(t, "policy", "check", "--repo", r.Dir), exitOK, "policy check after sign")

	// No serial yet: sign adds both keys, starting at 1.
	r.WriteFile(".mintmark/policy.yaml", []byte(withoutF86(after)))
	res = mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes", r.Path(".mintmark/policy.yaml"))
	wantCode(t, res, exitOK, "sign without a serial")
	if serial, _ := f86Keys(t, string(r.ReadFile(".mintmark/policy.yaml"))); serial != 1 {
		t.Errorf("serial %d, want 1", serial)
	}
}

// TestSign_F86_SopsAloneRefused: signing .sops.yaml without the policy would leave the policy's
// hash naming the old one: refused, and nothing is signed.
func TestSign_F86_SopsAloneRefused(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	r := aliceRepo(t, k)
	t.Setenv("MINTMARK_POLICY", "")
	res := mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes", r.Path(".sops.yaml"))
	if res.code == exitOK {
		t.Fatalf("signing .sops.yaml alone succeeded:\n%s", res.all())
	}
	wantOut(t, res, ".sops.yaml alone", "sign .sops.yaml together with the policy", "Nothing was signed.")
	if _, err := os.Stat(r.Path(".sops.yaml.sig")); err == nil {
		t.Error(".sops.yaml.sig was written")
	}
}

// TestRekey_F86_AlwaysSignsPolicy: US5 scenario 1. A rekey that signs .sops.yaml signs the
// policy with it: the next serial and the new .sops.yaml's hash, both in the plan.
func TestRekey_F86_AlwaysSignsPolicy(t *testing.T) {
	r := rekeyRepo(t)
	before, _ := f86Keys(t, string(r.ReadFile(".mintmark/policy.yaml")))
	_, b2 := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{b2, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	res := r.rekey(t, "--yes")
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	serial, hash := f86Keys(t, string(r.ReadFile(".mintmark/policy.yaml")))
	if serial != before+1 || hash != sha(r.ReadFile(".sops.yaml")) {
		t.Errorf("serial %d (want %d), hash %s (want the new .sops.yaml's)", serial, before+1, hash)
	}
	wantOut(t, res, "rekey", "serial "+strconv.FormatUint(before, 10)+" -> "+strconv.FormatUint(before+1, 10),
		"sops_config_sha256 "+hash, "signed .mintmark/policy.yaml", "signed .sops.yaml")
}

// TestPolicyCheck_F86_HashMismatch: US5 scenario 2. A .sops.yaml other than the one the policy
// names is an error, even with both signatures valid; the output shows the repository and serial.
func TestPolicyCheck_F86_HashMismatch(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	r := aliceRepo(t, k)
	t.Setenv("MINTMARK_POLICY", "")
	wantCode(t, mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes", r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml")), exitOK, "sign")
	res := mm(t, "policy", "check", "--repo", r.Dir)
	wantCode(t, res, exitOK, "policy check")
	wantOut(t, res, "policy check", "repository: "+testkit.TestRepository, "serial: ")

	r.WriteFile(".sops.yaml", append(r.ReadFile(".sops.yaml"), "# changed\n"...))
	testkit.SignFile(t, r.Repo, ".sops.yaml", k.Signer(), testkit.NSSops)
	res = mm(t, "policy", "check", "--repo", r.Dir)
	if res.code == exitOK {
		t.Fatalf("a .sops.yaml the policy does not name passed:\n%s", res.all())
	}
	wantOut(t, res, "policy check", ".sops.yaml does not match the policy's sops_config_sha256")
}

// TestRekey_F86_NeverSignedPolicy: review M1. rekey on a policy that has never been signed, with
// no serial or hash yet, checks it as it will sign it, signs exactly those bytes and writes
// serial 1.
func TestRekey_F86_NeverSignedPolicy(t *testing.T) {
	r := rekeyRepo(t)
	r.WriteFile(".mintmark/policy.yaml", []byte(withoutF86(string(r.ReadFile(".mintmark/policy.yaml")))))
	if err := os.Remove(r.Path(".mintmark/policy.yaml.sig")); err != nil {
		t.Fatal(err)
	}
	res := r.rekey(t, "--yes")
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	policy := r.ReadFile(".mintmark/policy.yaml")
	if serial, hash := f86Keys(t, string(policy)); serial != 1 || hash != sha(r.ReadFile(".sops.yaml")) {
		t.Errorf("serial %d, hash %s: want 1 and the .sops.yaml's", serial, hash)
	}
	wantOut(t, res, "rekey", "serial: 1 (if rekey signs the policy)", "serial none -> 1", "signed .mintmark/policy.yaml")
	if err := sshVerify(t, r.opKey.PublicKey, "alice", testkit.NSPolicy, r.Path(".mintmark/policy.yaml"), r.Path(".mintmark/policy.yaml.sig")); err != nil {
		t.Errorf("the signature is not over the policy written: %v", err)
	}
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Errorf("verify after rekey: exit %d\n%s", v.Code, v.Stdout)
	}
}

// TestPolicyCheck_F86_Preview: review M2. A policy being written or edited, not yet signed, is
// checked as sign will write it, saying so, with no F86 error; once signed it is checked as it
// is, so a .sops.yaml it does not name is an error.
func TestPolicyCheck_F86_Preview(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	r := aliceRepo(t, k)
	t.Setenv("MINTMARK_POLICY", "")
	r.WriteFile(".mintmark/policy.yaml", []byte(withoutF86(string(r.ReadFile(".mintmark/policy.yaml")))))
	res := mm(t, "policy", "check", "--repo", r.Dir)
	wantOut(t, res, "new policy", "checked as mintmark sign will write it", "serial: 1 (once signed)", "hosts:", "policy check: 0 errors")
	if strings.Contains(res.all(), "is missing") || strings.Contains(res.all(), "error: F86") {
		t.Errorf("a new policy reports an F86 error:\n%s", res.all())
	}

	wantCode(t, mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes", r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml")), exitOK, "sign")
	// Edited after signing, with .sops.yaml: a preview again, still no F86 error.
	r.WriteFile(".sops.yaml", append(r.ReadFile(".sops.yaml"), "# edited\n"...))
	r.WriteFile(".mintmark/policy.yaml", append(r.ReadFile(".mintmark/policy.yaml"), "# edited\n"...))
	res = mm(t, "policy", "check", "--repo", r.Dir)
	wantOut(t, res, "edited policy", "checked as mintmark sign will write it", "serial: 2 (once signed)", "policy check: 0 errors")
	if strings.Contains(res.all(), "error: F86") {
		t.Errorf("an edited policy reports an F86 error:\n%s", res.all())
	}
}

// TestSign_F86_PolicyFile: review L4 and a nit. sign keeps the policy's mode, refuses a policy
// that is a symbolic link before signing anything, and signs a policy given twice once.
func TestSign_F86_PolicyFile(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	r := aliceRepo(t, k)
	t.Setenv("MINTMARK_POLICY", "")
	p := r.Path(".mintmark/policy.yaml")
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	res := mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes", p, p, r.Path(".sops.yaml"))
	wantCode(t, res, exitOK, "sign")
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("mode after sign: %v %v, want 0640", fi.Mode(), err)
	}
	if n := strings.Count(res.stdout, "wrote .mintmark/policy.yaml.sig"); n != 1 {
		t.Errorf("the policy given twice was signed %d times:\n%s", n, res.stdout)
	}

	real := r.Path(".mintmark/real-policy.yaml")
	if err := os.Rename(p, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real-policy.yaml", p); err != nil {
		t.Fatal(err)
	}
	os.Remove(p + ".sig")
	res = mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes", p, r.Path(".sops.yaml"))
	if res.code == exitOK {
		t.Fatalf("signed a policy that is a symbolic link:\n%s", res.all())
	}
	wantOut(t, res, "symlink", "is a symbolic link", "Nothing was signed.")
	if fi, err := os.Lstat(p); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the symbolic link was replaced")
	}
	if _, err := os.Stat(p + ".sig"); err == nil {
		t.Error("policy.yaml.sig was written")
	}
}

// TestPolicyCheck_F86_PreviewWithoutKeys: re-review leftover 2. With no operator keys and a
// stale signature beside an edited policy, policy check still previews it rather than report an
// F86 error it cannot tell from editing.
func TestPolicyCheck_F86_PreviewWithoutKeys(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	r := aliceRepo(t, k)
	t.Setenv("MINTMARK_POLICY", "")
	wantCode(t, mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes", r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml")), exitOK, "sign")
	if err := os.Remove(r.Path(".mintmark/operator_signers")); err != nil {
		t.Fatal(err)
	}
	res := mm(t, "policy", "check", "--repo", r.Dir)
	wantCode(t, res, exitOK, "signed, no keys")
	if strings.Contains(res.all(), "checked as mintmark sign will write it") {
		t.Errorf("a signed policy naming this .sops.yaml was previewed:\n%s", res.all())
	}
	r.WriteFile(".sops.yaml", append(r.ReadFile(".sops.yaml"), "# edited\n"...))
	res = mm(t, "policy", "check", "--repo", r.Dir)
	wantOut(t, res, "edited, no keys", "checked as mintmark sign will write it", "policy check: 0 errors", "signatures not checked")
	if strings.Contains(res.all(), "error: F86") {
		t.Errorf("an F86 error without operator keys:\n%s", res.all())
	}
}
