package testkit

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// sshKeygenVerify checks an armored signature with ssh-keygen -Y verify against a one-line
// allowed_signers file for publicKey, and returns its combined output and error.
func sshKeygenVerify(t *testing.T, publicKey string, message, sig []byte, namespace string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	allowed := filepath.Join(dir, "allowed_signers")
	sigFile := filepath.Join(dir, "msg.sig")
	if err := os.WriteFile(allowed, []byte("operator "+publicKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigFile, sig, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "operator", "-n", namespace, "-s", sigFile)
	cmd.Env = toolEnv(nil)
	cmd.Stdin = strings.NewReader(string(message))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestSKKey_AgreesWithSSHKeygen: every signature the security-key helper makes is accepted by
// ssh-keygen -Y verify, and one over other content is refused, so the helper cannot drift from
// what OpenSSH accepts (research R2). ssh-keygen -Y verify does not look at the user-presence
// flag (measured with OpenSSH 9.6): a signature without it is accepted there, which shows that
// such a signature is otherwise valid and that Mintmark refuses it for the flag alone.
func TestSKKey_AgreesWithSSHKeygen(t *testing.T) {
	RequireTools(t)
	message := []byte("schema: mintmark-policy/v1\n")
	for _, typ := range []string{SKEd25519, SKECDSA} {
		t.Run(typ, func(t *testing.T) {
			k := NewSKKey(t, typ)
			if !strings.HasPrefix(k.PublicKey(), typ+" AAAA") {
				t.Fatalf("public key line %q", k.PublicKey())
			}
			if got := k.SSHPublicKey(t).Type(); got != typ {
				t.Fatalf("parsed key type %q", got)
			}

			out, err := sshKeygenVerify(t, k.PublicKey(), message, k.Sign(t, message, "mintmark-policy/v1", SKFlagUserPresent, 7), "mintmark-policy/v1")
			if err != nil {
				t.Fatalf("ssh-keygen refused a touched signature: %v\n%s", err, out)
			}

			out, err = sshKeygenVerify(t, k.PublicKey(), message, k.Sign(t, message, "mintmark-policy/v1", 0, 8), "mintmark-policy/v1")
			if err != nil {
				t.Fatalf("ssh-keygen refused an untouched but otherwise valid signature: %v\n%s", err, out)
			}

			_, err = sshKeygenVerify(t, k.PublicKey(), []byte("tampered\n"), k.Sign(t, message, "mintmark-policy/v1", SKFlagUserPresent, 9), "mintmark-policy/v1")
			if err == nil {
				t.Fatal("ssh-keygen accepted a signature over different content")
			}
		})
	}
}

// TestOperatorKey_AgentAndFingerprint: a key loaded into the test agent signs through it with
// only the public key named, and its fingerprint is ssh-keygen's.
func TestOperatorKey_AgentAndFingerprint(t *testing.T) {
	k := NewOperatorKey(t)
	fp := k.Fingerprint(t)
	if !strings.HasPrefix(fp, "SHA256:") || strings.HasSuffix(fp, "=") {
		t.Fatalf("fingerprint %q", fp)
	}
	env := NewAgent(t, k)
	msg := filepath.Join(t.TempDir(), "m")
	if err := os.WriteFile(msg, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, "", env, nil, "ssh-keygen", "-Y", "sign", "-q", "-f", k.Public, "-n", "mintmark-seal/v1", msg)
	sig, err := os.ReadFile(msg + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := sshKeygenVerify(t, k.PublicKey, []byte("hello\n"), sig, "mintmark-seal/v1"); err != nil {
		t.Fatalf("agent signature does not verify: %v\n%s", err, out)
	}
	if v := versionAtLeast("1.4.0", AgeKeygenMinVersion); !v {
		t.Error("versionAtLeast(1.4.0)")
	}
	for _, old := range []string{"1.1.1", "1.3.9", "x", "1.4"} {
		if versionAtLeast(old, AgeKeygenMinVersion) {
			t.Errorf("versionAtLeast(%q) is true", old)
		}
	}
	if !versionAtLeast("1.10.0", AgeKeygenMinVersion) {
		t.Error("versionAtLeast(1.10.0) is false")
	}
}

// TestRunPTY: the command sees a terminal, typed answers reach it, its exit status comes back,
// and an editor script writes its content into the file it is given.
func TestRunPTY(t *testing.T) {
	res := RunPTY(t, t.TempDir(), nil, "yes\n", "sh", "-c", `[ -t 0 ] && echo tty; read a; echo "got=$a"; exit 3`)
	if res.ExitCode != 3 || !strings.Contains(string(res.Transcript), "tty") || !strings.Contains(string(res.Transcript), "got=yes") {
		t.Fatalf("exit %d, transcript %q", res.ExitCode, res.Transcript)
	}
	target := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(target, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = RunPTY(t, "", nil, "", EditorScript(t, []byte("it's new\n")), target)
	if got, _ := os.ReadFile(target); res.ExitCode != 0 || string(got) != "it's new\n" {
		t.Fatalf("exit %d, file %q", res.ExitCode, got)
	}
	RunPTY(t, "", nil, "", EditorScript(t, nil), target)
	if got, _ := os.ReadFile(target); string(got) != "it's new\n" {
		t.Fatalf("unchanged editor changed the file: %q", got)
	}
}
