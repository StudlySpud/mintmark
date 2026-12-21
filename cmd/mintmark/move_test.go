package main

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

const svc1 = "hosts/app-host-01/secrets/myapp/"

// moveRepo is a sealRepo with a service directory of minted files on app-host-01 (one rotation:
// forbidden, one with an approval) and a sealed YAML file, committed as main.
func moveRepo(t *testing.T) *sealRepo {
	t.Helper()
	r := newSealRepo(t)
	t.Setenv("SOPS_AGE_KEY_FILE", r.opAge)
	for name, rotation := range map[string]string{"MYAPP_DATA_KEY": "forbidden", "MYAPP_JWT_SECRET": "allowed"} {
		testkit.Encrypt(t, r.Repo, svc1+name+".env.sops", name, testkit.Canary(name))
		testkit.Mint(t, r.Repo, svc1+name+".env.sops", r.mintKey, testkit.Fields{Rotation: rotation})
	}
	testkit.Approve(t, r.Repo, svc1+"MYAPP_JWT_SECRET.env.sops", r.opKey.Signer(), testkit.ApprovalFields{
		MintedFor: "app-host-01", Name: "MYAPP_JWT_SECRET", AcceptedBy: "alice",
		FromSHA256: strings.Repeat("a", 64), ToSHA256: strings.Repeat("b", 64)})
	testkit.EncryptAs(t, r.Repo, sealHost+"config.yaml", "yaml", []byte("smtp_password: "+testkit.Canary("smtp")+"\n"))
	testkit.Seal(t, r.Repo, sealHost+"config.yaml", r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Fatalf("fixture does not verify:\n%s", v.Stdout)
	}
	r.Commit("base")
	r.Branch("move")
	return r
}

func (r *sealRepo) move(t *testing.T, args ...string) result {
	t.Helper()
	full := append([]string{"move", "--repo", r.Dir, "--key", r.opKey.Private}, args...)
	res := mm(t, full...)
	testkit.CheckNoLeak(t, []byte(res.stdout), []byte(res.stderr))
	return res
}

// TestMove_US5_4_ServiceDirectory: scenario 4: each file moves with its receipt and approval
// unchanged to the template's path on app-host-02, re-keyed; verify --base reports each as moved
// with its minted_for.
func TestMove_US5_4_ServiceDirectory(t *testing.T) {
	r := moveRepo(t)
	svc2 := "hosts/app-host-02/secrets/myapp/"
	receipt, approval := r.ReadFile(svc1+"MYAPP_DATA_KEY.env.sops.mint"), r.ReadFile(svc1+"MYAPP_JWT_SECRET.env.sops.accept")
	res := r.move(t, "--yes", r.Path(strings.TrimSuffix(svc1, "/")), "--to", "app-host-02")
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	for _, want := range []string{"MYAPP_DATA_KEY (minted for app-host-01, rotation: forbidden) -> " + svc2 + "MYAPP_DATA_KEY.env.sops",
		"moved " + svc1 + "MYAPP_JWT_SECRET.env.sops to " + svc2 + "MYAPP_JWT_SECRET.env.sops", "verified:"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, res.stdout)
		}
	}
	if r.exists(svc1+"MYAPP_DATA_KEY.env.sops") || r.exists(svc1+"MYAPP_JWT_SECRET.env.sops.accept") {
		t.Error("the source is still there")
	}
	if string(r.ReadFile(svc2+"MYAPP_DATA_KEY.env.sops.mint")) != string(receipt) ||
		string(r.ReadFile(svc2+"MYAPP_JWT_SECRET.env.sops.accept")) != string(approval) {
		t.Error("a receipt or approval changed when moved")
	}
	if !strings.Contains(string(r.ReadFile(svc2+"MYAPP_DATA_KEY.env.sops")), r.b) {
		t.Error("not re-keyed for app-host-02")
	}
	v := testkit.Verify(t, r.Dir, "--base", "main")
	out := string(v.Stdout)
	if v.Code != 0 || !strings.Contains(out, "moved from "+svc1+"MYAPP_DATA_KEY.env.sops; minted for app-host-01") {
		t.Errorf("verify --base: exit %d:\n%s", v.Code, out)
	}

	// A sealed YAML file moves too, and is re-sealed.
	res = r.move(t, "--yes", r.Path(sealHost+"config.yaml"), "--to", "app-host-02")
	if res.code != 0 {
		t.Fatalf("sealed: exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	r.checkSealByHand(t, "hosts/app-host-02/hand/config.yaml")
}

// TestMove_US5_5_Refusals: scenario 5: a name twice on the destination, a host missing from the
// policy, and a hand-written .env.sops as the source are refused with nothing changed.
func TestMove_US5_5_Refusals(t *testing.T) {
	r := moveRepo(t)
	clash := "hosts/app-host-02/secrets/other/MYAPP_DATA_KEY.env.sops"
	testkit.Encrypt(t, r.Repo, clash, "MYAPP_DATA_KEY", testkit.Canary("clash"))
	testkit.Mint(t, r.Repo, clash, r.mintKey, testkit.Fields{MintedFor: "app-host-02"})
	hand := sealHost + "mail.env.sops"
	r.handDotenv(t, hand, "SMTP_PASSWORD")
	testkit.Seal(t, r.Repo, hand, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	watched := []string{svc1 + "MYAPP_DATA_KEY.env.sops", svc1 + "MYAPP_JWT_SECRET.env.sops", hand, clash}
	before := r.snapshot(t, watched...)

	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"name twice":   {[]string{r.Path(svc1 + "MYAPP_DATA_KEY.env.sops"), "--to", "app-host-02"}, "already has MYAPP_DATA_KEY"},
		"unknown host": {[]string{r.Path(svc1 + "MYAPP_JWT_SECRET.env.sops"), "--to", "db-host"}, "not a host in the policy"},
		"hand-written": {[]string{r.Path(hand), "--to", "app-host-02"}, "hand-written .env.sops"},
	} {
		t.Run(name, func(t *testing.T) {
			res := r.move(t, append([]string{"--yes"}, c.args...)...)
			if res.code != 1 || !strings.Contains(res.stderr, c.want) || !strings.Contains(res.stderr, "Nothing was moved") {
				t.Errorf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
			}
			after := r.snapshot(t, watched...)
			for _, p := range watched {
				if before[p] != after[p] {
					t.Errorf("%s changed", p)
				}
			}
			if r.exists("hosts/app-host-02/secrets/myapp") {
				t.Error("a destination was created")
			}
		})
	}
}

// TestMove_US5_9_DryRunAndYes: scenario 9 for move: --dry-run shows the plan and changes nothing;
// without --yes and without a terminal it asks nobody and changes nothing; --yes moves.
func TestMove_US5_9_DryRunAndYes(t *testing.T) {
	r := moveRepo(t)
	src := svc1 + "MYAPP_DATA_KEY.env.sops"
	watched := []string{src, src + ".mint", "hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops"}
	before := r.snapshot(t, watched...)

	res := r.move(t, "--dry-run", r.Path(src), "--to", "app-host-02")
	if res.code != 0 || !strings.Contains(res.stdout, "-> hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops") ||
		!strings.Contains(res.stdout, "Dry run: nothing was changed.") {
		t.Errorf("dry run: exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	if !maps.Equal(r.snapshot(t, watched...), before) {
		t.Fatal("a dry run changed files")
	}

	res = r.move(t, r.Path(src), "--to", "app-host-02")
	if res.code == 0 || !maps.Equal(r.snapshot(t, watched...), before) {
		t.Fatalf("without --yes or a terminal: exit %d, or files changed:\n%s%s", res.code, res.stdout, res.stderr)
	}

	res = r.move(t, "--yes", r.Path(src), "--to", "app-host-02")
	if res.code != 0 || r.exists(src) || !r.exists("hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops") {
		t.Errorf("--yes: exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
}

// TestMove_Review_UntrustedSeal: review finding: a sealed YAML file whose seal was made by a key
// that is not an operator's, or that no longer matches its seal, is refused, not re-sealed.
func TestMove_Review_UntrustedSeal(t *testing.T) {
	r := moveRepo(t)
	p := sealHost + "config.yaml"
	watched := []string{p, p + ".seal"}

	testkit.Seal(t, r.Repo, p, testkit.NewOperatorKey(t).Signer(), testkit.SealFields{SealedBy: "alice"})
	before := r.snapshot(t, watched...)
	res := r.move(t, "--yes", r.Path(p), "--to", "app-host-02")
	if res.code != 1 || !strings.Contains(res.stderr, "its seal's signature does not verify") || !maps.Equal(before, r.snapshot(t, watched...)) {
		t.Errorf("untrusted seal: exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}

	testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	testkit.EncryptAs(t, r.Repo, p, "yaml", []byte("smtp_password: "+testkit.Canary("other")+"\n"))
	before = r.snapshot(t, watched...)
	res = r.move(t, "--yes", r.Path(p), "--to", "app-host-02")
	if res.code != 1 || !strings.Contains(res.stderr, "its seal does not match it") || !maps.Equal(before, r.snapshot(t, watched...)) {
		t.Errorf("changed content: exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
}

// TestMove_Review_ResumeKeepsCompanions: review finding: a move interrupted after writing the
// destination file but before its receipt is finished by the next run with the receipt copied,
// not lost with the source.
func TestMove_Review_ResumeKeepsCompanions(t *testing.T) {
	r := moveRepo(t)
	src := svc1 + "MYAPP_DATA_KEY.env.sops"
	dst := "hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops"
	receipt := r.ReadFile(src + ".mint")
	r.WriteFile(dst, r.ReadFile(src)) // as an interrupted older run would leave it

	res := r.move(t, "--yes", r.Path(src), "--to", "app-host-02")
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	if !r.exists(dst+".mint") || string(r.ReadFile(dst+".mint")) != string(receipt) {
		t.Error("the receipt was lost")
	}
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Errorf("verify:\n%s", v.Stdout)
	}
}

// TestMove_Review_ValidatesToAndTemplate: review finding: --to and --path-template are checked
// even without the policy, so no destination can leave the repository; nothing changes.
func TestMove_Review_ValidatesToAndTemplate(t *testing.T) {
	r := moveRepo(t)
	r.WriteSopsYAML(testkit.Rule{Age: []string{r.a, r.op}}) // a catch-all rule
	src := svc1 + "MYAPP_DATA_KEY.env.sops"
	before := r.snapshot(t, src, src+".mint")
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"host outside":     {[]string{"hosts/{host}/secrets/{service}/{name}.env.sops", "../../../tmp/x"}, "is not a valid host name"},
		"template outside": {[]string{"../{host}/{service}/{name}.env.sops", "app-host-02"}, "--path-template has an empty, '.' or '..' segment"},
	} {
		res := r.move(t, "--yes", "--path-template", c.args[0], r.Path(src), "--to", c.args[1])
		if res.code != 2 || !strings.Contains(res.stderr, c.want) || !strings.Contains(res.stderr, "Nothing was moved") {
			t.Errorf("%s: exit %d:\n%s%s", name, res.code, res.stdout, res.stderr)
		}
	}
	if !maps.Equal(before, r.snapshot(t, src, src+".mint")) {
		t.Error("files changed")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(r.Dir), "tmp")); err == nil {
		t.Error("wrote outside the repository")
	}
}

// TestRekeyMove_Review_SealedSummary: review finding: verify --base lists a sealed YAML file that
// rekey re-keyed as re-keyed, and one that move moved as moved, not as changed or added.
func TestRekeyMove_Review_SealedSummary(t *testing.T) {
	r := moveRepo(t)
	p := sealHost + "config.yaml"
	res := r.move(t, "--yes", r.Path(p), "--to", "app-host-02")
	if res.code != 0 {
		t.Fatalf("move: exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	moved := "hosts/app-host-02/hand/config.yaml"
	v := testkit.Verify(t, r.Dir, "--base", "main")
	if out := string(v.Stdout); v.Code != 0 || !regexp.MustCompile(`moved\s+sealed\s+`+regexp.QuoteMeta(moved+", moved from "+p)).MatchString(out) {
		t.Errorf("after move: exit %d:\n%s", v.Code, out)
	}
	r.Commit("moved")
	r.Branch("rekey")

	_, b2 := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{b2, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	if res := mm(t, "rekey", "--repo", r.Dir, "--key", r.opKey.Private, "--yes"); res.code != 0 {
		t.Fatalf("rekey: exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	v = testkit.Verify(t, r.Dir, "--base", "move")
	out := string(v.Stdout)
	if v.Code != 0 || !regexp.MustCompile(`re-keyed\s+sealed\s+`+regexp.QuoteMeta(moved)).MatchString(out) {
		t.Errorf("after rekey: exit %d:\n%s", v.Code, out)
	}
}

// tree is every file of the repository's working copy, by path.
func (r *sealRepo) tree(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(r.Dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		b, err := os.ReadFile(p)
		out[p] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestMove_FR005_SharedDestination: two sealed files that would land on one path are refused, both
// named, before anything changes, whatever they hold; files with paths of their own still move.
func TestMove_FR005_SharedDestination(t *testing.T) {
	first, second, dst := "hosts/app-host-01/hand/config.yaml", "hosts/app-host-02/hand/config.yaml", "hosts/lab-host/hand/config.yaml"
	for name, same := range map[string]bool{"different content": false, "identical content": true} {
		t.Run(name, func(t *testing.T) {
			r := moveRepo(t)
			if same {
				r.WriteFile(second, r.ReadFile(first))
				r.WriteFile(second+".seal", r.ReadFile(first+".seal"))
			} else {
				testkit.EncryptAs(t, r.Repo, second, "yaml", []byte("smtp_password: "+testkit.Canary("second")+"\n"))
				testkit.Seal(t, r.Repo, second, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
			}
			before := r.tree(t)
			for _, flag := range []string{"--yes", "--dry-run"} {
				res := r.move(t, flag, r.Path("hosts"), "--to", "lab-host")
				if res.code != 1 || !strings.Contains(res.stderr, "Nothing was moved") || strings.Contains(res.stdout, "->") {
					t.Errorf("%s: exit %d:\n%s%s", flag, res.code, res.stdout, res.stderr)
				}
				for _, p := range []string{first, second, dst} {
					if !strings.Contains(res.stderr, p) {
						t.Errorf("%s: %s is not named:\n%s", flag, p, res.stderr)
					}
				}
				if !maps.Equal(r.tree(t), before) {
					t.Fatalf("%s changed files", flag)
				}
			}
		})
	}
	t.Run("separate destinations", func(t *testing.T) {
		r := moveRepo(t)
		if res := r.move(t, "--yes", r.Path("hosts"), "--to", "lab-host"); res.code != 0 || !r.exists(dst) || r.exists(first) {
			t.Errorf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
		}
	})
}
