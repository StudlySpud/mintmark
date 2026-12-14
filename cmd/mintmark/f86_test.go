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
