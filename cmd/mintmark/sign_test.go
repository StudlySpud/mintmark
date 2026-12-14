package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// sshVerify checks the signature in sigFile over file with ssh-keygen -Y verify, for pub under
// principal and namespace.
func sshVerify(t *testing.T, pub, principal, namespace, file, sigFile string) error {
	t.Helper()
	allowed := filepath.Join(t.TempDir(), "allowed")
	if err := os.WriteFile(allowed, []byte(principal+" "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", principal, "-n", namespace, "-s", sigFile)
	cmd.Stdin = bytes.NewReader(data)
	return cmd.Run()
}

// sshVerifyAllowed checks the signature in sigFile over file with ssh-keygen -Y verify against
// the allowed-signers file allowed.
func sshVerifyAllowed(t *testing.T, allowed, principal, namespace, file, sigFile string) error {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", principal, "-n", namespace, "-s", sigFile)
	cmd.Stdin = bytes.NewReader(data)
	return cmd.Run()
}

// aliceRepo is an opRepo whose operator signers name k as alice.
func aliceRepo(t *testing.T, k testkit.OperatorKey) *opRepo {
	t.Helper()
	r := newOpRepo(t)
	r.WriteOperatorSigners(strings.Replace(testkit.OperatorSigner(k.PublicKey), "operator ", "alice ", 1))
	return r
}

// TestSign_F75_PolicyAndSops: US1 scenario 7. sign writes policy.yaml.sig under
// mintmark-policy/v1 and .sops.yaml.sig under mintmark-sops/v1, which ssh-keygen accepts with
// that namespace and no other, and names the signer.
func TestSign_F75_PolicyAndSops(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	r := aliceRepo(t, k)
	t.Setenv("MINTMARK_POLICY", "")
	res := mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes",
		r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml"))
	wantCode(t, res, exitOK, "sign")
	wantOut(t, res, "sign", "signing as alice ("+k.Fingerprint(t)+")", "policy.yaml.sig", ".sops.yaml.sig")

	for file, ns := range map[string]string{".mintmark/policy.yaml": testkit.NSPolicy, ".sops.yaml": testkit.NSSops} {
		if err := sshVerify(t, k.PublicKey, "alice", ns, r.Path(file), r.Path(file+".sig")); err != nil {
			t.Errorf("%s.sig does not verify under %s: %v", file, ns, err)
		}
		for _, other := range []string{testkit.NSPolicy, testkit.NSSops, testkit.NSSeal, testkit.NSAccept, "mintmark/v1"} {
			if other != ns && sshVerify(t, k.PublicKey, "alice", other, r.Path(file), r.Path(file+".sig")) == nil {
				t.Errorf("%s.sig verifies under %s too", file, other)
			}
		}
	}

	res = mm(t, "policy", "check", "--repo", r.Dir)
	wantCode(t, res, exitOK, "policy check after sign")
	wantOut(t, res, "policy check after sign", "policy.yaml.sig: valid, signed by alice")
}

// TestSign_F75_FailingPolicySignsNothing: US1 scenario 8. A policy that fails policy check is not
// signed, nor is .sops.yaml given with it, and existing signatures are left as they were.
func TestSign_F75_FailingPolicySignsNothing(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	r := aliceRepo(t, k)
	r.WriteFile(".mintmark/policy.yaml.sig", []byte("old policy signature\n"))
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-0[12]/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	res := mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes",
		r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml"))
	wantCode(t, res, exitFailed, "identical hosts")
	wantOut(t, res, "identical hosts", "error: check 6", "Nothing was signed")
	if got := string(r.ReadFile(".mintmark/policy.yaml.sig")); got != "old policy signature\n" {
		t.Errorf("old signature changed: %q", got)
	}
	if _, err := os.Stat(r.Path(".sops.yaml.sig")); !os.IsNotExist(err) {
		t.Error(".sops.yaml.sig was written")
	}

	// The policy alone signs .sops.yaml with it, so it is checked against the edited .sops.yaml.
	res = mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes", r.Path(".mintmark/policy.yaml"))
	wantCode(t, res, exitFailed, "policy alone")
	wantOut(t, res, "policy alone", "error: check 6", "Nothing was signed")
}

// TestSign_Refusals: an unrecognised file, no key, a key with no operator signer entry, and no
// terminal without --yes each sign nothing; --dry-run shows the plan and signs nothing.
func TestSign_Refusals(t *testing.T) {
	k, other := testkit.NewOperatorKey(t), testkit.NewOperatorKey(t)
	r := aliceRepo(t, k)
	r.WriteFile("notes.txt", []byte("hello\n"))
	t.Setenv("MINTMARK_OPERATOR_KEY", "")
	policy := r.Path(".mintmark/policy.yaml")

	cases := []struct {
		name string
		args []string
		code int
		say  string
	}{
		{"unrecognised file", []string{"--key", k.Private, "--yes", policy, r.Path("notes.txt")}, exitCannotRun, "notes.txt"},
		{"no key", []string{"--yes", policy}, exitCannotRun, "MINTMARK_OPERATOR_KEY"},
		{"key not trusted", []string{"--key", other.Private, "--yes", policy}, exitCannotRun, other.Fingerprint(t)},
		{"no terminal", []string{"--key", k.Private, policy}, exitCannotRun, "--yes"},
		{"dry run", []string{"--key", k.Private, "--dry-run", policy}, exitOK, "Dry run"},
		{"no files", []string{"--key", k.Private, "--yes"}, exitCannotRun, "usage"},
		{"yes and dry run", []string{"--key", k.Private, "--yes", "--dry-run", policy}, exitCannotRun, "usage"},
	}
	for _, c := range cases {
		res := mm(t, append([]string{"sign", "--repo", r.Dir}, c.args...)...)
		wantCode(t, res, c.code, c.name)
		wantOut(t, res, c.name, c.say)
		for _, f := range []string{".mintmark/policy.yaml.sig", ".sops.yaml.sig", "notes.txt.sig"} {
			if _, err := os.Stat(r.Path(f)); !os.IsNotExist(err) {
				t.Fatalf("%s: %s was written", c.name, f)
			}
		}
	}

	// MINTMARK_OPERATOR_KEY names the key when --key is not given.
	t.Setenv("MINTMARK_OPERATOR_KEY", k.Private)
	wantCode(t, mm(t, "sign", "--repo", r.Dir, "--yes", policy), exitOK, "key from MINTMARK_OPERATOR_KEY")
}

// TestSign_NoOperatorSignersYet: at first setup the repository has no operator signers; sign
// still signs, saying the key's name cannot be shown, so the first trust files can be made.
func TestSign_NoOperatorSignersYet(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	r := newOpRepo(t)
	res := mm(t, "sign", "--repo", r.Dir, "--key", k.Private, "--yes", r.Path(".mintmark/policy.yaml"))
	wantCode(t, res, exitOK, "first setup")
	wantOut(t, res, "first setup", k.Fingerprint(t), "no operator signers")
	if err := sshVerify(t, k.PublicKey, "operator", testkit.NSPolicy, r.Path(".mintmark/policy.yaml"), r.Path(".mintmark/policy.yaml.sig")); err != nil {
		t.Error(err)
	}
}

// TestSign_F39_AgentKey: with the key in ssh-agent, --key may name the public key file.
func TestSign_F39_AgentKey(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	r := aliceRepo(t, k)
	agent := testkit.NewAgent(t, k)
	t.Setenv("SSH_AUTH_SOCK", strings.TrimPrefix(agent[0], "SSH_AUTH_SOCK="))
	res := mm(t, "sign", "--repo", r.Dir, "--key", k.Public, "--yes", r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml"))
	wantCode(t, res, exitOK, "agent")
	if err := sshVerify(t, k.PublicKey, "alice", testkit.NSSops, r.Path(".sops.yaml"), r.Path(".sops.yaml.sig")); err != nil {
		t.Error(err)
	}
	if err := sshVerify(t, k.PublicKey, "alice", testkit.NSPolicy, r.Path(".mintmark/policy.yaml"), r.Path(".mintmark/policy.yaml.sig")); err != nil {
		t.Error(err)
	}
}

// TestSign_US6_2_AllSeals: scenario 2. With bob's key B trusted beside alice's A, sign
// --all-seals re-signs every seal with B: each manifest stays byte for byte the same except
// sealed_by, now bob, and sealed_at is kept; ssh-keygen accepts each; verify passes; --signed-by
// lists nothing for A's seals. A seal no trusted key made is refused, and nothing is re-signed.
func TestSign_US6_2_AllSeals(t *testing.T) {
	r := newSealRepo(t)
	b := testkit.NewOperatorKey(t)
	bob := strings.Replace(testkit.OperatorSigner(b.PublicKey), "operator ", "bob ", 1)
	alice := strings.Replace(testkit.OperatorSigner(r.opKey.PublicKey), "operator ", "alice ", 1)
	r.WriteOperatorSigners(alice, bob)
	r.signTrust(t)
	ps := []string{sealHost + "mail.env.sops", sealHost + "vendor.env.sops"}
	r.handDotenv(t, ps[0], "SMTP_PASSWORD")
	r.handDotenv(t, ps[1], "VENDOR_API_TOKEN")
	wantCode(t, r.seal(t, "--all"), exitOK, "seal --all")
	before := map[string]string{}
	for _, p := range ps {
		before[p] = string(r.ReadFile(p + ".seal"))
	}

	res := mm(t, "sign", "--repo", r.Dir, "--key", b.Private, "--yes", "--all-seals")
	wantCode(t, res, exitOK, "sign --all-seals")
	wantOut(t, res, "sign --all-seals", "signing as bob", "sealed_by alice -> bob")
	for _, p := range ps {
		oldM, _, _ := strings.Cut(before[p], "\n\n")
		newM, _, _ := strings.Cut(string(r.ReadFile(p+".seal")), "\n\n")
		if want := strings.Replace(oldM, "sealed_by: alice\n", "sealed_by: bob\n", 1); newM != want {
			t.Errorf("%s manifest changed beyond sealed_by:\n--- before\n%s\n--- after\n%s", p, oldM, newM)
		}
		r.checkSealByHand(t, p)
	}
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Fatalf("verify after re-signing: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
	sb := testkit.Verify(t, r.Dir, "--signed-by", r.opKey.Fingerprint(t))
	for _, p := range ps {
		if strings.Contains(string(sb.Stdout), p) {
			t.Errorf("A still listed for %s:\n%s", p, sb.Stdout)
		}
	}

	// A seal made by an untrusted key is never vouched for.
	stranger := testkit.NewOperatorKey(t)
	testkit.Seal(t, r.Repo, ps[0], stranger.Signer(), testkit.SealFields{SealedBy: "alice"})
	keep := string(r.ReadFile(ps[1] + ".seal"))
	res = mm(t, "sign", "--repo", r.Dir, "--key", r.opKey.Private, "--yes", "--all-seals")
	wantCode(t, res, exitFailed, "sign --all-seals over an untrusted seal")
	wantOut(t, res, "refused", ps[0])
	if string(r.ReadFile(ps[1]+".seal")) != keep {
		t.Error("a seal was re-signed although another was refused")
	}
}

// TestSign_Issue21_AllApprovals: issue #21. After an operator key is replaced, --all-approvals
// re-signs every approval with the new key: each manifest stays byte for byte the same except
// accepted_by, accepted_at is kept, ssh-keygen accepts it, and verify passes once the old key is
// removed. An approval no trusted key made is refused, and nothing is re-signed.
func TestSign_Issue21_AllApprovals(t *testing.T) {
	r := newSealRepo(t)
	b := testkit.NewOperatorKey(t)
	bob := strings.Replace(testkit.OperatorSigner(b.PublicKey), "operator ", "bob ", 1)
	alice := strings.Replace(testkit.OperatorSigner(r.opKey.PublicKey), "operator ", "alice ", 1)
	r.WriteOperatorSigners(alice, bob)
	r.signTrust(t)
	minted := "hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops"
	testkit.Encrypt(t, r.Repo, minted, "MYAPP_DATA_KEY", testkit.Canary("data"))
	testkit.Mint(t, r.Repo, minted, r.mintKey, testkit.Fields{Rotation: "forbidden"})
	sealed := sealHost + "config.yaml"
	testkit.EncryptAs(t, r.Repo, sealed, "yaml", []byte("smtp_password: "+testkit.Canary("smtp")+"\n"))
	testkit.Seal(t, r.Repo, sealed, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	h := func(c string) string { return strings.Repeat(c, 64) }
	testkit.Approve(t, r.Repo, minted, r.opKey.Signer(), testkit.ApprovalFields{MintedFor: "app-host-01", Name: "MYAPP_DATA_KEY",
		AcceptedBy: "alice", FromSHA256: h("a"), ToSHA256: h("b")})
	testkit.Approve(t, r.Repo, sealed, r.opKey.Signer(), testkit.ApprovalFields{Path: sealed,
		AcceptedBy: "alice", FromSHA256: h("c"), ToSHA256: h("d")})
	accepts := []string{minted + ".accept", sealed + ".accept"}
	before := map[string]string{}
	for _, p := range accepts {
		before[p] = string(r.ReadFile(p))
	}

	res := mm(t, "sign", "--repo", r.Dir, "--key", b.Private, "--yes", "--all-seals", "--all-approvals")
	wantCode(t, res, exitOK, "sign --all-seals --all-approvals")
	wantOut(t, res, "sign --all-approvals", "signing as bob", "accepted_by alice -> bob", "sealed_by alice -> bob")
	for _, p := range accepts {
		oldM, _, _ := strings.Cut(before[p], "\n\n")
		newM, sig, _ := strings.Cut(string(r.ReadFile(p)), "\n\n")
		if want := strings.Replace(oldM, "accepted_by: alice\n", "accepted_by: bob\n", 1); newM != want {
			t.Errorf("%s manifest changed beyond accepted_by:\n--- before\n%s\n--- after\n%s", p, oldM, newM)
		}
		allowed := filepath.Join(t.TempDir(), "allowed")
		if err := os.WriteFile(allowed, []byte(bob+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		m, s := filepath.Join(t.TempDir(), "m"), filepath.Join(t.TempDir(), "s")
		if err := os.WriteFile(m, []byte(newM+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s, []byte(sig), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := sshVerifyAllowed(t, allowed, "bob", "mintmark-accept/v1", m, s); err != nil {
			t.Errorf("%s: ssh-keygen -Y verify: %v", p, err)
		}
	}

	// Re-sign the policy and .sops.yaml too, then remove alice: everything verifies, and she
	// signs nothing.
	wantCode(t, mm(t, "sign", "--repo", r.Dir, "--key", b.Private, "--yes", r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml")), exitOK, "sign policy and .sops.yaml")
	r.WriteOperatorSigners(bob)
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Fatalf("verify with alice removed: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
	if sb := testkit.Verify(t, r.Dir, "--signed-by", r.opKey.Fingerprint(t)); !strings.Contains(string(sb.Stdout), "Nothing in this repository is signed by") {
		t.Errorf("alice still signs something:\n%s", sb.Stdout)
	}

	// An approval no trusted key made is never vouched for; a single .accept can be named.
	stranger := testkit.NewOperatorKey(t)
	testkit.Approve(t, r.Repo, minted, stranger.Signer(), testkit.ApprovalFields{MintedFor: "app-host-01", Name: "MYAPP_DATA_KEY",
		AcceptedBy: "bob", FromSHA256: h("a"), ToSHA256: h("b")})
	keep := string(r.ReadFile(sealed + ".accept"))
	res = mm(t, "sign", "--repo", r.Dir, "--key", b.Private, "--yes", "--all-approvals")
	wantCode(t, res, exitFailed, "sign --all-approvals over an untrusted approval")
	wantOut(t, res, "untrusted approval", "refused", minted+".accept")
	if string(r.ReadFile(sealed+".accept")) != keep {
		t.Error("an approval was re-signed although another was refused")
	}
	res = mm(t, "sign", "--repo", r.Dir, "--key", b.Private, "--yes", r.Path(sealed+".accept"))
	wantCode(t, res, exitOK, "sign one .accept")
}

// Review finding: re-signing must not replace a valid signature with one verify rejects. A new
// signer whose entry starts after the kept accepted_at, or leaves out the namespace, is refused
// before anything is written.
func TestSign_Review_NewSignatureMustVerify(t *testing.T) {
	r := newSealRepo(t)
	b := testkit.NewOperatorKey(t)
	alice := strings.Replace(testkit.OperatorSigner(r.opKey.PublicKey), "operator ", "alice ", 1)
	r.WriteOperatorSigners(alice)
	r.signTrust(t)
	sealed := sealHost + "config.yaml"
	testkit.EncryptAs(t, r.Repo, sealed, "yaml", []byte("smtp_password: "+testkit.Canary("smtp")+"\n"))
	testkit.Seal(t, r.Repo, sealed, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	h := func(c string) string { return strings.Repeat(c, 64) }
	testkit.Approve(t, r.Repo, sealed, r.opKey.Signer(), testkit.ApprovalFields{Path: sealed,
		AcceptedBy: "alice", FromSHA256: h("c"), ToSHA256: h("d")}) // accepted_at 2026-12-07
	keep := map[string]string{sealed + ".seal": "", sealed + ".accept": ""}
	for p := range keep {
		keep[p] = string(r.ReadFile(p))
	}
	bobLine := strings.Replace(testkit.OperatorSigner(b.PublicKey), "operator ", "bob ", 1)
	for _, tc := range []struct{ name, entry, flag, file string }{
		{"valid-after past accepted_at", strings.Replace(bobLine, "namespaces=", `valid-after="20261210Z",namespaces=`, 1), "--all-approvals", sealed + ".accept"},
		{"valid-after past sealed_at", strings.Replace(bobLine, "namespaces=", `valid-after="20261210Z",namespaces=`, 1), "--all-seals", sealed + ".seal"},
		{"namespace left out", strings.Replace(bobLine, ",mintmark-accept/v1", "", 1), "--all-approvals", sealed + ".accept"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.entry == bobLine {
				t.Fatalf("test entry unchanged: %s", bobLine)
			}
			r.WriteOperatorSigners(alice, tc.entry)
			res := mm(t, "sign", "--repo", r.Dir, "--key", b.Private, "--yes", tc.flag)
			wantCode(t, res, exitFailed, "sign "+tc.flag)
			wantOut(t, res, tc.name, "refused", tc.file, "would not verify", "Nothing was signed.")
			for p, was := range keep {
				if string(r.ReadFile(p)) != was {
					t.Errorf("%s was rewritten", p)
				}
			}
		})
	}
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Fatalf("verify after the refusals: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
}

// Review finding: --all-seals and --all-approvals skip a tracked file deleted from the working
// tree, as verify does, instead of refusing to sign anything.
func TestSign_Review_SkipsDeletedFiles(t *testing.T) {
	r := newSealRepo(t)
	b := testkit.NewOperatorKey(t)
	alice := strings.Replace(testkit.OperatorSigner(r.opKey.PublicKey), "operator ", "alice ", 1)
	bob := strings.Replace(testkit.OperatorSigner(b.PublicKey), "operator ", "bob ", 1)
	r.WriteOperatorSigners(alice, bob)
	r.signTrust(t)
	sealed := sealHost + "config.yaml"
	testkit.EncryptAs(t, r.Repo, sealed, "yaml", []byte("smtp_password: "+testkit.Canary("smtp")+"\n"))
	testkit.Seal(t, r.Repo, sealed, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	h := func(c string) string { return strings.Repeat(c, 64) }
	testkit.Approve(t, r.Repo, sealed, r.opKey.Signer(), testkit.ApprovalFields{Path: sealed,
		AcceptedBy: "alice", FromSHA256: h("c"), ToSHA256: h("d")})
	r.Commit("seal and approve")
	if err := os.Remove(r.Path(sealed + ".accept")); err != nil {
		t.Fatal(err)
	}
	res := mm(t, "sign", "--repo", r.Dir, "--key", b.Private, "--yes", "--all-seals", "--all-approvals")
	wantCode(t, res, exitOK, "sign with a deleted approval")
	wantOut(t, res, "deleted approval", "sealed_by alice -> bob")
}
