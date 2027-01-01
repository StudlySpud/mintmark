package sshsig

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

const opNS = "mintmark-policy/v1"

// opKey is one operator key of each F39 type, with a function that signs a message with it.
type opKey struct {
	typ  string
	pub  string // authorized-keys line
	sign func(t *testing.T, msg []byte, namespace string, flags byte) []byte
}

func operatorKeys(t *testing.T) []opKey {
	t.Helper()
	ed := testkit.NewOperatorKey(t)
	keys := []opKey{{
		typ: ssh.KeyAlgoED25519,
		pub: ed.PublicKey,
		sign: func(t *testing.T, msg []byte, namespace string, _ byte) []byte {
			return testkit.Sign(t, ed.Private, msg, namespace, "")
		},
	}}
	hybrid := testkit.NewHybridKey(t, "alice")
	keys = append(keys, opKey{
		typ: ssh.KeyAlgoMLDSA44Ed25519,
		pub: hybrid.PublicKey,
		sign: func(t *testing.T, msg []byte, namespace string, _ byte) []byte {
			return testkit.Sign(t, hybrid.Private, msg, namespace, "")
		},
	})
	for _, typ := range []string{testkit.SKEd25519, testkit.SKECDSA} {
		sk := testkit.NewSKKey(t, typ)
		keys = append(keys, opKey{
			typ: typ,
			pub: sk.PublicKey() + " my-yubikey",
			sign: func(t *testing.T, msg []byte, namespace string, flags byte) []byte {
				return sk.Sign(t, msg, namespace, flags, 42)
			},
		})
	}
	return keys
}

// verifyOperatorBoth runs VerifyWith for an operator format and ssh-keygen -Y verify on the same
// inputs.
func verifyOperatorBoth(t *testing.T, allowed string, msg, armored []byte, namespace string) (ours, theirs error) {
	t.Helper()
	signers, err := ParseOperatorSigners([]byte(allowed))
	if err != nil {
		t.Fatal(err)
	}
	blob, err := Unarmor(armored)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ParseSignature(blob)
	if err == nil {
		_, ours = VerifyWith(msg, sig, Options{Namespace: namespace, KeyTypes: OperatorKeyTypes, At: time.Now()}, signers)
	} else {
		ours = err
	}
	dir := t.TempDir()
	for name, data := range map[string][]byte{"allowed": []byte(allowed), "sig": armored} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", filepath.Join(dir, "allowed"),
		"-I", "operator", "-n", namespace, "-s", filepath.Join(dir, "sig"))
	cmd.Stdin = strings.NewReader(string(msg))
	theirs = cmd.Run()
	return ours, theirs
}

// TestVerify_F39_OperatorKeyTypesAgreeWithSSHKeygen: signatures by each operator key type
// verify in Mintmark and with ssh-keygen; a changed message or a wrong namespace fails on
// both sides.
func TestVerify_F39_OperatorKeyTypesAgreeWithSSHKeygen(t *testing.T) {
	msg := []byte("schema: mintmark-policy/v1\n")
	for _, k := range operatorKeys(t) {
		t.Run(k.typ, func(t *testing.T) {
			allowed := `operator namespaces="mintmark-policy/v1,mintmark-sops/v1,mintmark-seal/v1,mintmark-accept/v1,mintmark-delete/v1,mintmark-seal-minted/v1" ` + k.pub + "\n"
			for _, c := range []struct {
				name string
				msg  []byte
				sig  []byte
				ok   bool
			}{
				{"valid", msg, k.sign(t, msg, opNS, testkit.SKFlagUserPresent), true},
				{"message changed", []byte("schema: mintmark-policy/v2\n"), k.sign(t, msg, opNS, testkit.SKFlagUserPresent), false},
				{"wrong namespace", msg, k.sign(t, msg, "mintmark/v1", testkit.SKFlagUserPresent), false},
			} {
				ours, theirs := verifyOperatorBoth(t, allowed, c.msg, c.sig, opNS)
				if (ours == nil) != c.ok || (theirs == nil) != c.ok {
					t.Errorf("%s: ours %v, ssh-keygen %v, want ok=%v", c.name, ours, theirs, c.ok)
				}
			}
		})
	}
}

// TestVerify_F39_UserPresenceRequired: a security-key signature without the user-presence flag
// is refused by Mintmark, although ssh-keygen -Y verify accepts it (research R2): the signature
// is otherwise valid, so the flag alone is why.
func TestVerify_F39_UserPresenceRequired(t *testing.T) {
	msg := []byte("schema: mintmark-policy/v1\n")
	for _, k := range operatorKeys(t)[2:] {
		t.Run(k.typ, func(t *testing.T) {
			ours, theirs := verifyOperatorBoth(t, "operator "+k.pub, msg, k.sign(t, msg, opNS, 0), opNS)
			if ours == nil {
				t.Error("Mintmark accepted a security-key signature made without a touch")
			} else if !strings.Contains(ours.Error(), "touch") {
				t.Errorf("error should say the touch is missing: %v", ours)
			}
			if theirs != nil {
				t.Errorf("ssh-keygen refused it (this test documents that it does not check the flag): %v", theirs)
			}
		})
	}
}

// TestVerify_ReceiptsRefuseSecurityKeys: a receipt signed by a security key is refused (receipt
// contract), even when the signature is otherwise valid; and the minter's allowed_signers refuses
// the key.
func TestVerify_ReceiptsRefuseSecurityKeys(t *testing.T) {
	sk := testkit.NewSKKey(t, testkit.SKEd25519)
	msg := []byte("mintmark/v1\n")
	blob, err := Unarmor(sk.Sign(t, msg, ns, testkit.SKFlagUserPresent, 1))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ParseSignature(blob)
	if err != nil {
		t.Fatal(err)
	}
	signers, err := ParseOperatorSigners([]byte("mint-01 " + sk.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(msg, sig, ns, "mint-01", time.Now(), signers); err == nil || !strings.Contains(err.Error(), "key type") {
		t.Errorf("a receipt signed by a security key was accepted: %v", err)
	}
	if _, err := ParseAllowedSigners([]byte("mint-01 " + sk.PublicKey())); err == nil {
		t.Error("the minter's allowed_signers accepted a security key")
	}
}

// TestParseOperatorSigners: every operator key type parses with its options and comment kept as
// written; any other type is refused.
func TestParseOperatorSigners(t *testing.T) {
	keys := operatorKeys(t)
	var lines []string
	for _, k := range keys {
		lines = append(lines, `operator valid-after="20260101Z",namespaces="mintmark-seal/v1" `+k.pub)
	}
	lines[0] += "  two  spaces"
	signers, err := ParseOperatorSigners([]byte(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range signers {
		if s.PublicKey.Type() != keys[i].typ {
			t.Errorf("entry %d: type %s, want %s", i, s.PublicKey.Type(), keys[i].typ)
		}
		if s.ValidAfter.IsZero() || len(s.Namespaces) != 1 {
			t.Errorf("entry %d: options lost: %+v", i, s)
		}
	}
	if signers[0].Comment != "operator-test  two  spaces" || signers[1].Comment != "alice" || signers[2].Comment != "my-yubikey" {
		t.Errorf("comments %q, %q, %q", signers[0].Comment, signers[1].Comment, signers[2].Comment)
	}
	for _, bad := range []string{
		"operator ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7",
		"operator ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY=",
		"operator ssh-dss AAAAB3NzaC1kc3M=",
	} {
		if _, err := ParseOperatorSigners([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestFingerprint_MatchesSSHKeygen: Fingerprint is exactly what ssh-keygen -l prints, for each
// operator key type.
func TestFingerprint_MatchesSSHKeygen(t *testing.T) {
	for _, k := range operatorKeys(t) {
		f := filepath.Join(t.TempDir(), "k.pub")
		if err := os.WriteFile(f, []byte(k.pub+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		signers, err := ParseOperatorSigners([]byte("operator " + k.pub))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := Fingerprint(signers[0].PublicKey), testkit.Fingerprint(t, f); got != want {
			t.Errorf("%s: Fingerprint %s, ssh-keygen %s", k.typ, got, want)
		}
	}
}

// TestVerify_F85_OperatorNameMustBeAPrincipal: a seal's sealed_by (or an approval's accepted_by)
// must be a principal of the entry whose key verified, for every operator key type, as
// ssh-keygen -Y verify -I <name> also requires. The refusal names both names.
func TestVerify_F85_OperatorNameMustBeAPrincipal(t *testing.T) {
	msg := []byte("mintmark-seal/v1\nsealed_by: alice\n")
	for _, k := range operatorKeys(t) {
		t.Run(k.typ, func(t *testing.T) {
			sigs, err := ParseOperatorSigners([]byte("bob,carol " + k.pub + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			blob, err := Unarmor(k.sign(t, msg, "mintmark-seal/v1", testkit.SKFlagUserPresent))
			if err != nil {
				t.Fatal(err)
			}
			sig, err := ParseSignature(blob)
			if err != nil {
				t.Fatal(err)
			}
			o := Options{Namespace: "mintmark-seal/v1", KeyTypes: OperatorKeyTypes, At: time.Now()}
			for name, ok := range map[string]bool{"bob": true, "carol": true, "alice": false} {
				o.Principal = name
				_, err := VerifyWith(msg, sig, o, sigs)
				if (err == nil) != ok {
					t.Errorf("principal %s: err %v, want ok=%v", name, err, ok)
				}
				if !ok && (err == nil || !strings.Contains(err.Error(), "alice") || !strings.Contains(err.Error(), "bob,carol")) {
					t.Errorf("refusal should name alice and bob,carol: %v", err)
				}
			}
		})
	}
}
