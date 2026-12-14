package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestPolicyCheck_F38_DefaultPath: US1 scenario 1. With no arguments, policy check uses the
// repository's .mintmark/policy.yaml, prints that path, names each host with its recipient
// source and count, and says the signatures were not checked when no operator keys are present.
func TestPolicyCheck_F38_DefaultPath(t *testing.T) {
	r := newOpRepo(t)
	t.Chdir(r.Dir)
	t.Setenv("MINTMARK_POLICY", "")
	res := mm(t, "policy", "check")
	wantCode(t, res, exitOK, "good policy")
	wantOut(t, res, "good policy",
		"policy: .mintmark/policy.yaml (the repository's)",
		"app-host-01: 2 recipients from .sops.yaml rule 1",
		"lab-host: 2 recipients inline",
		"signatures not checked")
}

// TestPolicyCheck_F38_OtherPath: US1 scenario 1a. --policy and MINTMARK_POLICY name a policy
// kept outside the repository; the path used is printed, and --policy wins.
func TestPolicyCheck_F38_OtherPath(t *testing.T) {
	r := newOpRepo(t)
	outside := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(outside, r.ReadFile(".mintmark/policy.yaml"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.WritePolicy("not: a policy\n")

	t.Setenv("MINTMARK_POLICY", outside)
	res := mm(t, "policy", "check", "--repo", r.Dir)
	wantCode(t, res, exitOK, "MINTMARK_POLICY")
	wantOut(t, res, "MINTMARK_POLICY", "policy: "+outside+" (from MINTMARK_POLICY)")

	res = mm(t, "policy", "check", "--repo", r.Dir, "--policy", r.Path(".mintmark/policy.yaml"))
	wantCode(t, res, exitFailed, "--policy wins over MINTMARK_POLICY")
	wantOut(t, res, "--policy", "(from --policy)", "not")
}

// TestPolicyCheck_N3_GrammarFails: US1 scenario 2. A policy with an unknown field fails naming
// it; one that cannot be read cannot run.
func TestPolicyCheck_N3_GrammarFails(t *testing.T) {
	r := newOpRepo(t)
	r.WritePolicy(r.policy() + "extra_field: true\n")
	res := mm(t, "policy", "check", "--repo", r.Dir)
	wantCode(t, res, exitFailed, "unknown field")
	wantOut(t, res, "unknown field", "extra_field")

	res = mm(t, "policy", "check", "--repo", r.Dir, "--policy", filepath.Join(r.Dir, "missing.yaml"))
	wantCode(t, res, exitCannotRun, "missing policy")
}

// TestPolicyCheck_F62_FindingsAndExit: a check error fails (exit 1) and a warning alone passes,
// every finding printed with its check and what to do.
func TestPolicyCheck_F62_FindingsAndExit(t *testing.T) {
	r := newOpRepo(t)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op, r.classic}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r.b, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
		testkit.Rule{PathRegex: `^shared/`, Age: []string{r.op}},
	)
	r.StampPolicy() // as sign would: the policy names the edited .sops.yaml (F86)
	res := mm(t, "policy", "check", "--repo", r.Dir)
	wantCode(t, res, exitFailed, "classic recipient")
	wantOut(t, res, "classic recipient", "error: check 4", "app-host-01", "warning: check 8", "^shared/", "1 error, 1 warning")

	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r.b, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
		testkit.Rule{PathRegex: `^shared/`, Age: []string{r.op}},
	)
	r.StampPolicy()
	res = mm(t, "policy", "check", "--repo", r.Dir)
	wantCode(t, res, exitOK, "warning only")
	wantOut(t, res, "warning only", "warning: check 8", "0 errors, 1 warning")
}

// TestPolicyCheck_F41_Signatures: US1 scenario 9. With operator keys from a data directory,
// both signatures are checked and their signer named; a file edited after signing, a signature
// by an untrusted key or under the wrong namespace, or a missing signature fails, naming the
// file.
func TestPolicyCheck_F41_Signatures(t *testing.T) {
	r := newOpRepo(t)
	k, other := testkit.NewOperatorKey(t), testkit.NewOperatorKey(t)
	data := t.TempDir()
	if err := os.WriteFile(filepath.Join(data, "operator_signers"),
		[]byte(strings.Replace(testkit.OperatorSigner(k.PublicKey), "operator ", "alice ", 1)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sign := func(s testkit.OpSigner, policyNS, sopsNS string) {
		testkit.SignFile(t, r.Repo, ".mintmark/policy.yaml", s, policyNS)
		testkit.SignFile(t, r.Repo, ".sops.yaml", s, sopsNS)
	}
	check := func() result { return mm(t, "policy", "check", "--repo", r.Dir, "--data-dir", data) }

	sign(k.Signer(), testkit.NSPolicy, testkit.NSSops)
	res := check()
	wantCode(t, res, exitOK, "both signed")
	wantOut(t, res, "both signed", "policy.yaml.sig: valid, signed by alice ("+k.Fingerprint(t)+")",
		".sops.yaml.sig: valid, signed by alice")

	policy := r.ReadFile(".mintmark/policy.yaml")
	r.WritePolicy(string(policy) + "# edited after signing\n")
	res = check()
	wantCode(t, res, exitFailed, "policy edited")
	wantOut(t, res, "policy edited", "policy.yaml.sig: ")
	r.WritePolicy(string(policy))

	for name, c := range map[string]struct {
		signer           testkit.OpSigner
		policyNS, sopsNS string
		file             string
	}{
		"untrusted key":     {other.Signer(), testkit.NSPolicy, testkit.NSSops, "policy.yaml.sig"},
		"wrong namespace":   {k.Signer(), testkit.NSPolicy, testkit.NSPolicy, ".sops.yaml.sig"},
		"policy under sops": {k.Signer(), testkit.NSSops, testkit.NSSops, "policy.yaml.sig"},
	} {
		sign(c.signer, c.policyNS, c.sopsNS)
		res := check()
		wantCode(t, res, exitFailed, name)
		wantOut(t, res, name, c.file+": invalid")
	}

	sign(k.Signer(), testkit.NSPolicy, testkit.NSSops)
	if err := os.Remove(r.Path(".sops.yaml.sig")); err != nil {
		t.Fatal(err)
	}
	res = check()
	wantCode(t, res, exitFailed, "missing signature")
	wantOut(t, res, "missing signature", ".sops.yaml.sig: missing", "mintmark sign")
}

// TestPolicyCheck_F39_KeyTypes: US1 scenario 10. Policies signed with each operator key type,
// security keys included, are accepted; the repository's own operator signers are used when no
// flag names others.
func TestPolicyCheck_F39_KeyTypes(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	sk1, sk2 := testkit.NewSKKey(t, testkit.SKEd25519), testkit.NewSKKey(t, testkit.SKECDSA)
	for name, c := range map[string]struct {
		pub    string
		signer testkit.OpSigner
	}{
		"ssh-ed25519":                        {k.PublicKey, k.Signer()},
		"sk-ssh-ed25519@openssh.com":         {sk1.PublicKey(), sk1.Signer(testkit.SKFlagUserPresent)},
		"sk-ecdsa-sha2-nistp256@openssh.com": {sk2.PublicKey(), sk2.Signer(testkit.SKFlagUserPresent)},
	} {
		t.Run(name, func(t *testing.T) {
			r := newOpRepo(t)
			r.WriteOperatorSigners(testkit.OperatorSigner(c.pub))
			testkit.SignFile(t, r.Repo, ".mintmark/policy.yaml", c.signer, testkit.NSPolicy)
			testkit.SignFile(t, r.Repo, ".sops.yaml", c.signer, testkit.NSSops)
			res := mm(t, "policy", "check", "--repo", r.Dir)
			wantCode(t, res, exitOK, name)
			wantOut(t, res, name, "policy.yaml.sig: valid, signed by operator")
		})
	}
}

// TestPolicyCheck_Usage: bad arguments cannot run.
func TestPolicyCheck_Usage(t *testing.T) {
	r := newOpRepo(t)
	for name, args := range map[string][]string{
		"no subcommand":       {"policy"},
		"unknown subcommand":  {"policy", "lint"},
		"unknown flag":        {"policy", "check", "--repo", r.Dir, "--nope"},
		"argument":            {"policy", "check", "--repo", r.Dir, "extra"},
		"repeated flag":       {"policy", "check", "--repo", r.Dir, "--repo", r.Dir},
		"both signer sources": {"policy", "check", "--repo", r.Dir, "--data-dir", t.TempDir(), "--operator-signers", "x"},
		"not a repository":    {"policy", "check", "--repo", t.TempDir()},
	} {
		wantCode(t, mm(t, args...), exitCannotRun, name)
	}
}
