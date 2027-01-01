package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

const removedLine = "Recipients were removed."

// commandLines are the commands a message gives ready to paste: its lines that run sops.
func commandLines(out string) []string {
	var cmds []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "sops ") {
			cmds = append(cmds, l)
		}
	}
	return cmds
}

// opensWith reports whether the age identity in keyFile opens the dotenv file data holds.
func opensWith(t *testing.T, keyFile string, data []byte) (string, bool) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.env.sops")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sops", "--disable-version-check", "decrypt", "--input-type", "dotenv", "--output-type", "dotenv", p)
	cmd.Env = append(os.Environ(), "SOPS_AGE_KEY_FILE="+keyFile)
	out, err := cmd.Output()
	return string(out), err == nil
}

// withOldRecipients is what the holder of a removed key tries: the current file, with the
// recipient lines of an old version from Git history.
func withOldRecipients(current, old []byte) []byte {
	var out []string
	for _, l := range strings.Split(strings.TrimSuffix(string(current), "\n"), "\n") {
		if !strings.HasPrefix(l, "sops_age__") {
			out = append(out, l)
		}
	}
	for _, l := range strings.Split(string(old), "\n") {
		if strings.HasPrefix(l, "sops_age__") {
			out = append(out, l)
		}
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// TestRekey_65_NewDataKeyShutsOutTheRemovedKey: issue #65, FR-001 to FR-004. rekey keeps the data
// key, so a removed key and an old version open the current file. The commands rekey prints, run
// as they are printed, end that, and the file is sealed and verifies.
func TestRekey_65_NewDataKeyShutsOutTheRemovedKey(t *testing.T) {
	r := newSealRepo(t)
	t.Setenv("SOPS_AGE_KEY_FILE", r.opAge)
	oldKey, old := testkit.NewAgeKey(t, true)
	_, renewed := testkit.NewAgeKey(t, true)
	rules := func(host1 string) {
		r.WriteSopsYAML(
			testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{host1, r.op}},
			testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r.b, r.op}},
			testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
		)
	}
	rules(old)
	wantCode(t, mm(t, "sign", "--repo", r.Dir, "--key", r.opKey.Private, "--yes",
		r.Path(".mintmark/policy.yaml"), r.Path(".sops.yaml")), exitOK, "sign")
	const file, yaml = "hosts/app-host-01/.env.sops", "hosts/app-host-01/it's odd/config.yaml"
	value := testkit.Canary("smtp")
	testkit.EncryptLines(t, r.Repo, file, "SMTP_PASSWORD="+value)
	testkit.EncryptAs(t, r.Repo, yaml, "yaml", []byte("token: "+testkit.Canary("token")+"\n"))
	minted := "hosts/app-host-01/secrets/myapp/MYAPP_KEY.env.sops"
	testkit.Encrypt(t, r.Repo, minted, "MYAPP_KEY", testkit.Canary("MYAPP_KEY"))
	testkit.Mint(t, r.Repo, minted, r.mintKey, testkit.Fields{MintedFor: "app-host-01"})
	wantCode(t, r.seal(t, r.Path(file), r.Path(yaml)), exitOK, "seal")
	history := r.ReadFile(file)
	r.Commit("before")

	rules(renewed)
	res := r.rekey(t, "--yes")
	wantCode(t, res, exitOK, "rekey")
	wantOut(t, res, "rekey", removedLine, "Git history", "any value added to them later", minted, "mintmark mint --replace",
		`"Approving a forbidden rotation"`, `"Rebuilding a host"`, "1. Give each sealed file a new data key", "2. Only then change every value",
		"3. Replace each minted secret")
	cmds := commandLines(res.stdout)
	if len(cmds) != 2 || !strings.Contains(res.stdout,
		"sops rotate -i --input-type dotenv --output-type dotenv "+file+" && mintmark seal "+file+"\n") {
		t.Fatalf("commands %q:\n%s", cmds, res.stdout)
	}

	// The gap the message is about.
	if _, ok := opensWith(t, oldKey, r.ReadFile(file)); ok {
		t.Fatal("the removed key opens the re-keyed file directly")
	}
	if got, ok := opensWith(t, oldKey, withOldRecipients(r.ReadFile(file), history)); !ok || !strings.Contains(got, value) {
		t.Fatal("the removed key and the old recipient lines do not open the re-keyed file: is the gap gone from sops?")
	}

	// The printed commands, exactly as printed, in a shell at the repository's root; seal asks.
	env := []string{"MINTMARK_OPERATOR_KEY=" + r.opKey.Private, "SOPS_AGE_KEY_FILE=" + r.opAge,
		"PATH=" + filepath.Dir(testkit.Binary(t)) + string(os.PathListSeparator) + os.Getenv("PATH")}
	for _, c := range cmds {
		if out := testkit.RunPTY(t, r.Dir, env, "y\n", "sh", "-c", c); out.ExitCode != 0 || !strings.Contains(string(out.Transcript), "verified:") {
			t.Fatalf("%s: exit %d\n%s", c, out.ExitCode, out.Transcript)
		}
	}
	if _, ok := opensWith(t, oldKey, withOldRecipients(r.ReadFile(file), history)); ok {
		t.Error("after sops rotate, the removed key and the old recipient lines still open the file")
	}
	if got, ok := opensWith(t, r.opAge, r.ReadFile(file)); !ok || !strings.Contains(got, "SMTP_PASSWORD="+value) {
		t.Error("after sops rotate, the operator cannot open the file, or its value changed")
	}
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 {
		t.Errorf("verify after sops rotate and seal: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
}

// TestRekey_65_OnlyAddedSaysNothing: FR-001: with a recipient only added, nothing is said of
// removed ones, whose advice would be noise.
func TestRekey_65_OnlyAddedSaysNothing(t *testing.T) {
	r := rekeyRepo(t)
	_, extra := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r.b, r.op, extra}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	res := r.rekey(t, "--yes")
	wantCode(t, res, exitOK, "rekey")
	wantOut(t, res, "rekey", "re-keyed "+host2Minted)
	if strings.Contains(res.all(), removedLine) || strings.Contains(res.all(), "sops rotate") {
		t.Errorf("a recipient was only added, yet:\n%s", res.stdout)
	}
}

// TestMove_65_SealedFile: FR-005: a moved sealed file keeps its data key too, so the source host's
// key gets the same advice; a moved minted file, whose value never changes in place, does not.
func TestMove_65_SealedFile(t *testing.T) {
	r := moveRepo(t)
	res := r.move(t, "--yes", r.Path(sealHost+"config.yaml"), "--to", "app-host-02")
	wantCode(t, res, exitOK, "move a sealed file")
	wantOut(t, res, "move a sealed file", removedLine,
		"sops rotate -i --input-type yaml --output-type yaml hosts/app-host-02/hand/config.yaml && mintmark seal hosts/app-host-02/hand/config.yaml")
	res = r.move(t, "--yes", r.Path(strings.TrimSuffix(svc1, "/")), "--to", "app-host-02")
	wantCode(t, res, exitOK, "move minted files")
	if strings.Contains(res.all(), removedLine) {
		t.Errorf("only minted files moved, yet:\n%s", res.stdout)
	}
}
