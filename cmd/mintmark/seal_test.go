package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

const sealHost = "hosts/app-host-01/hand/"

// sealRepo is an opRepo with a minter key and an operator key trusted as alice.
type sealRepo struct {
	*opRepo
	opKey    testkit.OperatorKey
	mintKey  string
	mintPubK string
}

// sealCommitted is the date of every commit in a sealRepo.
const sealCommitted = "2026-12-10T00:00:00Z"

func newSealRepo(t *testing.T) *sealRepo {
	t.Helper()
	r := &sealRepo{opRepo: newOpRepo(t), opKey: testkit.NewOperatorKey(t)}
	// Every commit is dated sealCommitted, so seal --minted can be given a --since after it that is
	// not in the future.
	r.Date = sealCommitted
	r.mintKey, r.mintPubK = testkit.NewSigningKey(t)
	r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", r.mintPubK))
	r.WriteOperatorSigners(strings.Replace(testkit.OperatorSigner(r.opKey.PublicKey), "operator ", "alice ", 1))
	r.signTrust(t)
	return r
}

// signTrust signs .sops.yaml and the policy with the operator key, as check 8 needs.
func (r *sealRepo) signTrust(t *testing.T) {
	t.Helper()
	testkit.SignFile(t, r.Repo, ".sops.yaml", r.opKey.Signer(), testkit.NSSops)
	testkit.SignFile(t, r.Repo, ".mintmark/policy.yaml", r.opKey.Signer(), testkit.NSPolicy)
}

// seal runs mintmark seal with the operator key and --yes.
func (r *sealRepo) seal(t *testing.T, args ...string) result {
	t.Helper()
	res := mm(t, append([]string{"seal", "--repo", r.Dir, "--key", r.opKey.Private, "--yes"}, args...)...)
	testkit.CheckNoLeak(t, []byte(res.stdout), []byte(res.stderr))
	return res
}

// handDotenv writes a hand-written dotenv file.
func (r *sealRepo) handDotenv(t *testing.T, p string, names ...string) {
	t.Helper()
	var lines []string
	for _, n := range names {
		lines = append(lines, n+"="+testkit.Canary(n))
	}
	testkit.EncryptLines(t, r.Repo, p, lines...)
}

// checkSealByHand checks a seal as the seal contract's hand check does (SC-002): the signature
// with ssh-keygen -Y verify under the sealed_by name, and the content hash with grep and
// sha256sum for dotenv, sha256sum for other formats.
func (r *sealRepo) checkSealByHand(t *testing.T, p string) {
	t.Helper()
	s := string(r.ReadFile(p + ".seal"))
	manifest, sig, ok := strings.Cut(s, "\n\n")
	if !ok {
		t.Fatalf("%s.seal has no empty line", p)
	}
	manifest += "\n"
	var by, hash string
	for _, l := range strings.Split(manifest, "\n") {
		if v, ok := strings.CutPrefix(l, "sealed_by: "); ok {
			by = v
		}
		if v, ok := strings.CutPrefix(l, "content_sha256: "); ok {
			hash = v
		}
	}
	dir := t.TempDir()
	for name, data := range map[string]string{"manifest": manifest, "signature": sig} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", `ssh-keygen -Y verify -f "$1" -I "$2" -n mintmark-seal/v1 -s "$3" < "$4"`, "sh",
		r.Path(".mintmark/operator_signers"), by, filepath.Join(dir, "signature"), filepath.Join(dir, "manifest"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%s.seal does not verify by hand: %v\n%s", p, err, out)
	}
	var got string
	if strings.HasSuffix(p, ".env.sops") {
		out, err := exec.Command("sh", "-c", `grep -vE '^sops_age__list_[0-9]+__map_(recipient|enc)=' "$1" | sha256sum`, "sh", r.Path(p)).Output()
		if err != nil {
			t.Fatal(err)
		}
		got = strings.Fields(string(out))[0]
	} else {
		sum := sha256.Sum256(r.ReadFile(p))
		got = hex.EncodeToString(sum[:])
	}
	if got != hash {
		t.Errorf("%s: hand-computed hash %s, seal says %s", p, got, hash)
	}
}

// TestSeal_F76_All: scenario 7. seal --all seals exactly the SOPS files with neither a receipt
// nor a seal, leaves the rest alone, and verify then passes; run again, it changes nothing.
func TestSeal_F76_All(t *testing.T) {
	r := newSealRepo(t)
	minted := "hosts/app-host-01/secrets/myapp/DB_PASSWORD.env.sops"
	testkit.Encrypt(t, r.Repo, minted, "DB_PASSWORD", testkit.Canary("db"))
	testkit.Mint(t, r.Repo, minted, r.mintKey, testkit.Fields{})
	done := sealHost + "done.env.sops"
	r.handDotenv(t, done, "DONE_TOKEN")
	testkit.Seal(t, r.Repo, done, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	before := string(r.ReadFile(done + ".seal"))
	mail, cfg := sealHost+"mail.env.sops", sealHost+"config.yaml"
	r.handDotenv(t, mail, "SMTP_PASSWORD", "VENDOR_API_TOKEN")
	testkit.EncryptAs(t, r.Repo, cfg, "yaml", []byte("k: "+testkit.Canary("k")+"\n"))

	res := r.seal(t, "--all")
	wantCode(t, res, exitOK, "seal --all")
	wantOut(t, res, "seal --all", mail, cfg, "verified")
	if strings.Contains(res.stdout, "seal  "+minted) || strings.Contains(res.stdout, "seal  "+done) {
		t.Errorf("plan includes a minted or sealed file:\n%s", res.stdout)
	}
	if _, err := os.Stat(r.Path(minted + ".seal")); !os.IsNotExist(err) {
		t.Error("a minted file was sealed")
	}
	if string(r.ReadFile(done+".seal")) != before {
		t.Error("an existing seal was rewritten")
	}
	for _, p := range []string{mail, cfg} {
		r.checkSealByHand(t, p)
		if !strings.Contains(string(r.ReadFile(p+".seal")), "sealed_by: alice\n") {
			t.Errorf("%s.seal does not name alice", p)
		}
	}

	res = r.seal(t, "--all")
	wantCode(t, res, exitOK, "seal --all again")
	wantOut(t, res, "seal --all again", "Nothing to do")
}

// TestSeal_F72_OneFile: sealing one file writes its seal; sealing it again while it matches
// changes nothing; once the file changes, it is sealed again.
func TestSeal_F72_OneFile(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "mail.env.sops"
	r.handDotenv(t, p, "SMTP_PASSWORD")
	wantCode(t, r.seal(t, r.Path(p)), exitOK, "seal")
	r.checkSealByHand(t, p)
	first := string(r.ReadFile(p + ".seal"))

	res := r.seal(t, r.Path(p))
	wantCode(t, res, exitOK, "seal again")
	wantOut(t, res, "seal again", "already sealed")
	if string(r.ReadFile(p+".seal")) != first {
		t.Error("a matching seal was rewritten")
	}

	r.handDotenv(t, p, "SMTP_PASSWORD")
	wantCode(t, r.seal(t, r.Path(p)), exitOK, "reseal")
	if string(r.ReadFile(p+".seal")) == first {
		t.Error("a changed file was not sealed again")
	}
	r.checkSealByHand(t, p)
}

// TestSeal_FR022_Refusals: scenarios 8 and 9. A minted file, wrong recipients, a plaintext value
// and a name another file of the host defines are refused, naming the problem, and no seal is
// written.
func TestSeal_FR022_Refusals(t *testing.T) {
	r := newSealRepo(t)
	minted := "hosts/app-host-01/secrets/myapp/SMTP_PASSWORD.env.sops"
	testkit.Encrypt(t, r.Repo, minted, "SMTP_PASSWORD", testkit.Canary("smtp"))
	testkit.Mint(t, r.Repo, minted, r.mintKey, testkit.Fields{})

	wrong := sealHost + "wrong.env.sops"
	r.handDotenv(t, wrong, "WRONG_TOKEN")
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/hand/wrong`, Age: []string{r.b, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r.b, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	r.signTrust(t)
	plain := sealHost + "plain.env.sops"
	r.handDotenv(t, plain, "PLAIN_TOKEN")
	r.WriteFile(plain, append(r.ReadFile(plain), []byte("EXTRA_TOKEN="+testkit.Canary("extra")+"\n")...))
	dup := sealHost + "dup.env.sops"
	r.handDotenv(t, dup, "SMTP_PASSWORD")

	for name, c := range map[string]struct{ path, say string }{
		"minted":     {minted, "receipt"},
		"recipients": {wrong, "recipients"},
		"plaintext":  {plain, "line"},
		"duplicate":  {dup, "SMTP_PASSWORD"},
	} {
		res := r.seal(t, r.Path(c.path))
		wantCode(t, res, exitFailed, name)
		wantOut(t, res, name, c.path, c.say, "nothing was sealed")
		if _, err := os.Stat(r.Path(c.path + ".seal")); !os.IsNotExist(err) {
			t.Errorf("%s: a seal was written", name)
		}
	}

	res := r.seal(t, "--all")
	wantCode(t, res, exitFailed, "--all with refusals")
	wantOut(t, res, "--all with refusals", "nothing was sealed")
	for _, p := range []string{wrong, plain, dup} {
		if _, err := os.Stat(r.Path(p + ".seal")); !os.IsNotExist(err) {
			t.Errorf("--all sealed %s, which would fail verify", p)
		}
	}
}

// TestSeal_Usage: files or --all, not both; a key with no operator signer entry, a non-SOPS
// file and a missing file are refused before anything is signed.
func TestSeal_Usage(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "mail.env.sops"
	r.handDotenv(t, p, "SMTP_PASSWORD")
	r.WriteFile("notes.txt", []byte("hello\n"))
	stranger := testkit.NewOperatorKey(t)
	for name, c := range map[string]struct {
		args []string
		code int
	}{
		"nothing named":    {[]string{"seal", "--repo", r.Dir, "--key", r.opKey.Private, "--yes"}, exitCannotRun},
		"files and --all":  {[]string{"seal", "--repo", r.Dir, "--key", r.opKey.Private, "--yes", "--all", r.Path(p)}, exitCannotRun},
		"key not trusted":  {[]string{"seal", "--repo", r.Dir, "--key", stranger.Private, "--yes", r.Path(p)}, exitCannotRun},
		"not a SOPS file":  {[]string{"seal", "--repo", r.Dir, "--key", r.opKey.Private, "--yes", r.Path("notes.txt")}, exitCannotRun},
		"missing file":     {[]string{"seal", "--repo", r.Dir, "--key", r.opKey.Private, "--yes", r.Path("nope.env.sops")}, exitCannotRun},
		"outside the repo": {[]string{"seal", "--repo", r.Dir, "--key", r.opKey.Private, "--yes", filepath.Join(t.TempDir(), "x.env.sops")}, exitCannotRun},
		"dry run":          {[]string{"seal", "--repo", r.Dir, "--key", r.opKey.Private, "--dry-run", r.Path(p)}, exitOK},
	} {
		res := mm(t, c.args...)
		wantCode(t, res, c.code, name)
		if _, err := os.Stat(r.Path(p + ".seal")); !os.IsNotExist(err) {
			t.Fatalf("%s: a seal was written", name)
		}
	}
}
