package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/sshsig"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// trust is a directory with a signed policy and .sops.yaml, and the operator keys that trust them.
type trust struct {
	dir, policy, sops string
	op                testkit.OperatorKey
	signers           []sshsig.Signer
}

func newTrust(t *testing.T) *trust {
	t.Helper()
	k := newKeys(t)
	tr := &trust{dir: t.TempDir(), op: testkit.NewOperatorKey(t)}
	tr.policy, tr.sops = filepath.Join(tr.dir, "policy.yaml"), filepath.Join(tr.dir, ".sops.yaml")
	sops := goodSops(k)
	tr.write(t, tr.sops, sops, NamespaceSops)
	pol := strings.Replace(goodPolicy(k, ""), "serial: 1\n", "serial: 7\n", 1)
	tr.write(t, tr.policy, strings.Replace(pol, zeroHash, SHA256([]byte(sops)), 1), NamespacePolicy)
	var err error
	if tr.signers, err = sshsig.ParseOperatorSigners([]byte(testkit.OperatorSigner(tr.op.PublicKey) + "\n")); err != nil {
		t.Fatal(err)
	}
	return tr
}

// write writes a file and signs it in ns with the trust's operator key.
func (tr *trust) write(t *testing.T, path, text, ns string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	tr.sign(t, path, ns, tr.op)
}

func (tr *trust) sign(t *testing.T, path, ns string, k testkit.OperatorKey) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sig", testkit.Sign(t, k.Private, data, ns, ""), 0o644); err != nil {
		t.Fatal(err)
	}
}

// dropLine removes the policy's line starting with prefix and signs it again.
func (tr *trust) dropLine(t *testing.T, prefix string) {
	t.Helper()
	data, err := os.ReadFile(tr.policy)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, l := range strings.SplitAfter(string(data), "\n") {
		if !strings.HasPrefix(l, prefix) {
			kept = append(kept, l)
		}
	}
	tr.write(t, tr.policy, strings.Join(kept, ""), NamespacePolicy)
}

// wantReasons asserts Load refused, with a reason holding each of the strings.
func wantReasons(t *testing.T, l *Loaded, reasons []string, contains ...string) {
	t.Helper()
	if l != nil {
		l.Close()
		t.Fatal("loaded, want refused")
	}
	all := strings.Join(reasons, "\n")
	for _, c := range contains {
		if !strings.Contains(all, c) {
			t.Errorf("reasons do not name %q:\n%s", c, all)
		}
	}
}

// TestLoad_Good: a signed, checked, bound pair loads, naming who signed each and its hash.
func TestLoad_Good(t *testing.T) {
	tr := newTrust(t)
	l, reasons := Load(tr.policy, tr.sops, "acme/app", tr.signers)
	if l == nil {
		t.Fatalf("refused: %v", reasons)
	}
	defer l.Close()
	pData, _ := os.ReadFile(tr.policy)
	sData, _ := os.ReadFile(tr.sops)
	fp := tr.op.Fingerprint(t)
	if l.Policy.Serial != 7 || l.PolicyAt.SHA256 != SHA256(pData) || l.SopsAt.SHA256 != SHA256(sData) ||
		l.PolicyAt.Signer != "operator" || l.PolicyAt.Fingerprint != fp || l.SopsAt.Fingerprint != fp ||
		l.PolicyAt.Path != tr.policy || l.SopsAt.Path != tr.sops {
		t.Errorf("loaded %+v %+v", l.PolicyAt, l.SopsAt)
	}
	if got, err := l.Rules.RecipientsFor("hosts/app-host-01/secrets/x/X.env.sops"); err != nil || len(got) != 2 {
		t.Errorf("rules not usable: %v %v", got, err)
	}
}

// TestLoad_SopsFromPolicy: without an override, .sops.yaml is the policy's sops_config_file;
// a policy naming none, with no override, is refused.
func TestLoad_SopsFromPolicy(t *testing.T) {
	tr := newTrust(t)
	text, _ := os.ReadFile(tr.policy)
	tr.write(t, tr.policy, strings.Replace(string(text), "/repo/.sops.yaml", tr.sops, 1), NamespacePolicy)
	l, reasons := Load(tr.policy, "", "acme/app", tr.signers)
	if l == nil {
		t.Fatalf("refused: %v", reasons)
	}
	l.Close()
	// Every host inline, so the policy needs no sops_config_file; F86 still binds a .sops.yaml.
	tr.write(t, tr.policy, minimal, NamespacePolicy)
	l, reasons = Load(tr.policy, "", "acme/app", tr.signers)
	wantReasons(t, l, reasons, "names no sops_config_file")
}

// TestLoad_Refused: each way a trust file can be untrustworthy is a reason, naming the file.
func TestLoad_Refused(t *testing.T) {
	cases := map[string]struct {
		breakIt func(t *testing.T, tr *trust)
		want    []string
	}{
		"no operator keys": {func(t *testing.T, tr *trust) { tr.signers = nil }, []string{"no operator key is trusted"}},
		"policy missing":   {func(t *testing.T, tr *trust) { os.Remove(tr.policy) }, []string{"cannot read", "policy.yaml"}},
		"policy unsigned":  {func(t *testing.T, tr *trust) { os.Remove(tr.policy + ".sig") }, []string{"policy.yaml has no signature"}},
		"sops unsigned":    {func(t *testing.T, tr *trust) { os.Remove(tr.sops + ".sig") }, []string{".sops.yaml has no signature"}},
		"policy signed in the sops namespace": {func(t *testing.T, tr *trust) { tr.sign(t, tr.policy, NamespaceSops, tr.op) },
			[]string{"policy.yaml.sig is not a valid operator signature"}},
		"sops signed by an unknown key": {func(t *testing.T, tr *trust) { tr.sign(t, tr.sops, NamespaceSops, testkit.NewOperatorKey(t)) },
			[]string{".sops.yaml.sig is not a valid operator signature"}},
		"policy changed after signing": {func(t *testing.T, tr *trust) {
			f, _ := os.OpenFile(tr.policy, os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("# edited\n")
			f.Close()
		}, []string{"policy.yaml.sig is not a valid operator signature"}},
		"sops replaced by another signed one": {func(t *testing.T, tr *trust) {
			data, _ := os.ReadFile(tr.sops)
			tr.write(t, tr.sops, string(data)+"# another\n", NamespaceSops)
		}, []string{"does not match the policy's sops_config_sha256"}},
		"policy does not parse": {func(t *testing.T, tr *trust) { tr.write(t, tr.policy, "colour: blue\n", NamespacePolicy) },
			[]string{`unknown key "colour"`}},
		"policy fails a check": {func(t *testing.T, tr *trust) {
			data, _ := os.ReadFile(tr.policy)
			tr.write(t, tr.policy, strings.Replace(string(data), "  app-host-02:\n", "  app-host-03:\n", 1), NamespacePolicy)
		}, []string{"fails policy check", "app-host-03"}},
		"policy without the hash": {func(t *testing.T, tr *trust) { tr.dropLine(t, "sops_config_sha256:") },
			[]string{"sops_config_sha256 is missing"}},
		"policy without the serial": {func(t *testing.T, tr *trust) { tr.dropLine(t, "serial:") },
			[]string{"policy.yaml: policy line 1: serial is missing: sign the policy again with mintmark sign, which sets it"}},
		"policy for another repository": {func(t *testing.T, tr *trust) {
			data, _ := os.ReadFile(tr.policy)
			tr.write(t, tr.policy, strings.Replace(string(data), "repository: acme/app", "repository: acme/other", 1), NamespacePolicy)
		}, []string{"the policy is for repository acme/other, not acme/app"}},
		"sig not a regular file": {func(t *testing.T, tr *trust) {
			os.Remove(tr.policy + ".sig")
			os.Mkdir(tr.policy+".sig", 0o755)
		}, []string{"policy.yaml.sig", "not a regular file"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			tr := newTrust(t)
			c.breakIt(t, tr)
			l, reasons := Load(tr.policy, tr.sops, "acme/app", tr.signers)
			wantReasons(t, l, reasons, c.want...)
		})
	}
}

// TestLoad_EveryReason: Load reports every problem, not only the first.
func TestLoad_EveryReason(t *testing.T) {
	tr := newTrust(t)
	os.Remove(tr.policy + ".sig")
	data, _ := os.ReadFile(tr.sops)
	if err := os.WriteFile(tr.sops, append(data, "# changed\n"...), 0o644); err != nil {
		t.Fatal(err)
	}
	l, reasons := Load(tr.policy, tr.sops, "acme/app", tr.signers)
	wantReasons(t, l, reasons, "policy.yaml has no signature", ".sops.yaml.sig is not a valid", "does not match the policy's sops_config_sha256")
	if len(reasons) != 3 {
		t.Errorf("%d reasons, want 3: %v", len(reasons), reasons)
	}
}
