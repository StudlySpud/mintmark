package sshsig

import (
	"bytes"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestVerify_64_HybridReceipt: a receipt signature by a real ssh-keygen with an ssh-mldsa44-ed25519
// key verifies against allowed_signers holding that key. Both halves are checked: with either one
// changed it fails, so breaking Ed25519 alone forges nothing.
func TestVerify_64_HybridReceipt(t *testing.T) {
	key := testkit.NewHybridKey(t, "mint-01")
	msg := []byte("mintmark/v1\n")
	signers, err := ParseAllowedSigners([]byte(testkit.AllowedSigner("mint-01", key.PublicKey) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	armored := testkit.Sign(t, key.Private, msg, ns, "")
	verify := func(blob, msg []byte) error {
		sig, err := ParseSignature(blob)
		if err != nil {
			return err
		}
		_, err = Verify(msg, sig, ns, "mint-01", time.Now(), signers)
		return err
	}
	blob, err := Unarmor(armored)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(blob, msg); err != nil {
		t.Fatalf("a genuine signature: %v", err)
	}
	if err := verify(blob, []byte("mintmark/v2\n")); err == nil {
		t.Error("a changed message was accepted")
	}
	// The composite signature ends the blob: ML-DSA-44's 2420 bytes, then Ed25519's 64.
	const ed, mldsa = 64, 2420
	for name, at := range map[string]int{"Ed25519": len(blob) - ed + 5, "ML-DSA": len(blob) - ed - mldsa + 5} {
		bad := bytes.Clone(blob)
		bad[at] ^= 1
		if err := verify(bad, msg); err == nil {
			t.Errorf("a signature whose %s half was changed was accepted", name)
		}
	}
}

// TestVerify_64_FixedOpenSSHSignature: the signature in testdata was made by Debian's OpenSSH
// 10.6p2 (testdata/README.md), so verifying stays proven where a later ssh-keygen runs the tests.
func TestVerify_64_FixedOpenSSHSignature(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	block, _ := pem.Decode(read("openssh-10.6-hybrid.sig"))
	sig, err := ParseSignature(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signers, err := ParseAllowedSigners(read("openssh-10.6-hybrid.allowed_signers"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(read("openssh-10.6-hybrid.message"), sig, ns, "mint-01", time.Now(), signers); err != nil {
		t.Error(err)
	}
}

// TestCheckSupported_64: every accepted type works in this build; where ML-DSA is left out
// (GOFIPS140=v1.0.0 go test), only the hybrid type does not, and the message says what to do.
func TestCheckSupported_64(t *testing.T) {
	for _, typ := range append([]string{"ssh-unknown"}, OperatorKeyTypes...) {
		err := CheckSupported(typ)
		if typ == ssh.KeyAlgoMLDSA44Ed25519 && !mldsaBuilt {
			if err == nil || !strings.Contains(err.Error(), "Go 1.27 or later") {
				t.Errorf("%s: %v, want what to do about it", typ, err)
			}
		} else if err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
	if _, err := ParseAllowedSigners([]byte("mint-01 ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTk=\n")); !mldsaBuilt &&
		(err == nil || !strings.Contains(err.Error(), "Go 1.27 or later")) {
		t.Errorf("allowed_signers in a build without ML-DSA: %v", err)
	}
}
