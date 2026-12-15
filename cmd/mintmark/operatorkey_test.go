package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestOperatorKey_F40_AddListRemove: US1 scenario 11. Keys are added to a data directory,
// listed with their fingerprints, and removed by fingerprint; removing the last warns.
func TestOperatorKey_F40_AddListRemove(t *testing.T) {
	data := t.TempDir()
	k1, k2 := testkit.NewOperatorKey(t), testkit.NewOperatorKey(t)
	sk := testkit.NewSKKey(t, testkit.SKECDSA)
	fp1, fp2 := k1.Fingerprint(t), k2.Fingerprint(t)

	res := mm(t, "operator-key", "add", "--data-dir", data, k1.PublicKey)
	wantCode(t, res, exitOK, "add")
	wantOut(t, res, "add", "added", fp1, "ssh-ed25519")
	wantCode(t, mm(t, "operator-key", "add", "--data-dir", data, "--name", "alice", k2.PublicKey), exitOK, "add with name")
	wantCode(t, mm(t, "operator-key", "add", "--data-dir", data, sk.PublicKey()), exitOK, "add security key")
	res = mm(t, "operator-key", "add", "--data-dir", data, k1.PublicKey)
	wantCode(t, res, exitOK, "add again")
	wantOut(t, res, "add again", "already")

	res = mm(t, "operator-key", "list", "--data-dir", data)
	wantCode(t, res, exitOK, "list")
	wantOut(t, res, "list", fp1, fp2, "alice", "operator", "sk-ecdsa-sha2-nistp256@openssh.com", "operator-test")

	res = mm(t, "operator-key", "list", "--data-dir", data, "--json")
	wantCode(t, res, exitOK, "list --json")
	var keys []struct{ Fingerprint, Type, Principal, Comment string }
	if err := json.Unmarshal([]byte(res.stdout), &keys); err != nil || len(keys) != 3 || keys[1].Principal != "alice" || keys[0].Fingerprint != fp1 {
		t.Errorf("list --json = %s (%v)", res.stdout, err)
	}

	wantCode(t, mm(t, "operator-key", "remove", "--data-dir", data, fp2), exitOK, "remove")
	res = mm(t, "operator-key", "remove", "--data-dir", data, fp2)
	wantCode(t, res, exitFailed, "remove unknown")
	wantOut(t, res, "remove unknown", fp2)

	signers, _ := os.ReadFile(filepath.Join(data, "operator_signers"))
	if strings.Contains(string(signers), strings.Fields(k2.PublicKey)[1]) {
		t.Error("removed key still in the file")
	}

	wantCode(t, mm(t, "operator-key", "remove", "--data-dir", data, fp1), exitOK, "remove second")
	_, skFP, _ := strings.Cut(strings.TrimSpace(mm(t, "operator-key", "list", "--data-dir", data).stdout), "SHA256:")
	res = mm(t, "operator-key", "remove", "--data-dir", data, "SHA256:"+strings.Fields(skFP)[0])
	wantCode(t, res, exitOK, "remove last")
	wantOut(t, res, "remove last", "no operator key")
}

// TestOperatorKey_F40_RefusedWithoutEcho: a private key, a malformed line and an unsupported
// key type are refused, and the input is not echoed.
func TestOperatorKey_F40_RefusedWithoutEcho(t *testing.T) {
	data := t.TempDir()
	rsa := "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCanaryRsaKeyBody operator-test"
	for name, in := range map[string]string{
		"private key": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACanaryPrivateBody\n-----END OPENSSH PRIVATE KEY-----\n",
		"malformed":   "ssh-ed25519 CanaryNotBase64!!",
		"rsa":         rsa,
	} {
		res := mm(t, "operator-key", "add", "--data-dir", data, in)
		if res.code == exitOK {
			t.Errorf("%s: accepted", name)
		}
		if strings.Contains(res.all(), "Canary") {
			t.Errorf("%s: input echoed: %s", name, res.all())
		}
	}
	if _, err := os.Stat(filepath.Join(data, "operator_signers")); !os.IsNotExist(err) {
		t.Error("a refused key created the file")
	}
}

// TestOperatorKey_Usage: the data directory must exist; bad arguments cannot run.
func TestOperatorKey_Usage(t *testing.T) {
	k := testkit.NewOperatorKey(t)
	for name, args := range map[string][]string{
		"no subcommand":    {"operator-key"},
		"unknown":          {"operator-key", "rotate"},
		"missing data dir": {"operator-key", "add", "--data-dir", filepath.Join(t.TempDir(), "no"), k.PublicKey},
		"add two keys":     {"operator-key", "add", "--data-dir", t.TempDir(), k.PublicKey, k.PublicKey},
		"remove no fp":     {"operator-key", "remove", "--data-dir", t.TempDir()},
		"list with arg":    {"operator-key", "list", "--data-dir", t.TempDir(), "x"},
		"bad name":         {"operator-key", "add", "--data-dir", t.TempDir(), "--name", "Alice Smith", k.PublicKey},
	} {
		wantCode(t, mm(t, args...), exitCannotRun, name)
	}
}

// TestOperatorKey_US5_AC2_AuditEvents: operator-key add and remove each append one event, with
// the key's name and fingerprint, source command; an add that changes nothing appends none.
func TestOperatorKey_US5_AC2_AuditEvents(t *testing.T) {
	data := t.TempDir()
	k := testkit.NewOperatorKey(t)
	fp := k.Fingerprint(t)
	wantCode(t, mm(t, "operator-key", "add", "--data-dir", data, "--name", "alice", k.PublicKey), exitOK, "add")
	wantCode(t, mm(t, "operator-key", "add", "--data-dir", data, k.PublicKey), exitOK, "add again")
	wantCode(t, mm(t, "operator-key", "remove", "--data-dir", data, fp), exitOK, "remove")
	ev := auditEvents(t, data)
	if len(ev) != 2 {
		t.Fatalf("%d events, want 2: %v", len(ev), ev)
	}
	for i, want := range []string{"operator_key_added", "operator_key_removed"} {
		if ev[i]["event"] != want || ev[i]["key_name"] != "alice" || ev[i]["fingerprint"] != fp || ev[i]["source"] != "command" {
			t.Errorf("event %d: %v, want %s of alice %s", i, ev[i], want, fp)
		}
	}
}

// TestOperatorKey_L3_RemovePolicySignerWarns: removing the key that signed the policy in force
// warns that the minter stops minting within 30 seconds; removing another key does not, and a
// --policy that cannot be read says the check could not be made.
func TestOperatorKey_L3_RemovePolicySignerWarns(t *testing.T) {
	data := t.TempDir()
	k1, k2 := testkit.NewOperatorKey(t), testkit.NewOperatorKey(t)
	fp1, fp2 := k1.Fingerprint(t), k2.Fingerprint(t)
	for _, k := range []testkit.OperatorKey{k1, k2} {
		wantCode(t, mm(t, "operator-key", "add", "--data-dir", data, k.PublicKey), exitOK, "add")
	}
	pol := filepath.Join(t.TempDir(), "policy.yaml")
	body := []byte("version: 1\n")
	if err := os.WriteFile(pol, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pol+".sig", testkit.Sign(t, k1.Private, body, "mintmark-policy", "sha512"), 0o644); err != nil {
		t.Fatal(err)
	}

	res := mm(t, "operator-key", "remove", "--data-dir", data, "--policy", pol, fp2)
	wantCode(t, res, exitOK, "remove other")
	if strings.Contains(res.stderr, "signed the policy") {
		t.Errorf("removing a key that did not sign the policy warned: %s", res.stderr)
	}

	res = mm(t, "operator-key", "remove", "--data-dir", data, "--policy", pol, fp1)
	wantCode(t, res, exitOK, "remove signer")
	wantOut(t, res, "remove signer", "this key signed the policy in force", "within 30 seconds", pol)

	wantCode(t, mm(t, "operator-key", "add", "--data-dir", data, k2.PublicKey), exitOK, "add back")
	res = mm(t, "operator-key", "remove", "--data-dir", data, "--policy", filepath.Join(t.TempDir(), "missing.yaml"), fp2)
	wantCode(t, res, exitOK, "remove, policy unreadable")
	wantOut(t, res, "remove, policy unreadable", "cannot check whether this key signed")
}
