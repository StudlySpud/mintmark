package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

const (
	host2Minted = "hosts/app-host-02/secrets/myapp/MYAPP_API_KEY.env.sops"
	host2Sealed = "hosts/app-host-02/hand/config.yaml"
	host1Minted = "hosts/app-host-01/secrets/myapp/MYAPP_DB_KEY.env.sops"
	labMinted   = "hosts/lab-host/secrets/myapp/LAB_TOKEN.env.sops"
)

// rekeyRepo is a sealRepo with minted and sealed files on several hosts, all signed and
// verifying, and sops able to find the operator's age key.
func rekeyRepo(t *testing.T) *sealRepo {
	t.Helper()
	r := newSealRepo(t)
	t.Setenv("SOPS_AGE_KEY_FILE", r.opAge)
	for p, host := range map[string]string{host2Minted: "app-host-02", host1Minted: "app-host-01", labMinted: "lab-host"} {
		name := strings.TrimSuffix(p[strings.LastIndex(p, "/")+1:], ".env.sops")
		testkit.Encrypt(t, r.Repo, p, name, testkit.Canary(name))
		testkit.Mint(t, r.Repo, p, r.mintKey, testkit.Fields{MintedFor: host})
	}
	testkit.EncryptAs(t, r.Repo, host2Sealed, "yaml", []byte("smtp_password: "+testkit.Canary("smtp")+"\n"))
	testkit.Seal(t, r.Repo, host2Sealed, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Fatalf("fixture does not verify:\n%s", v.Stdout)
	}
	return r
}

func (r *sealRepo) rekey(t *testing.T, args ...string) result {
	t.Helper()
	res := mm(t, append([]string{"rekey", "--repo", r.Dir, "--key", r.opKey.Private}, args...)...)
	testkit.CheckNoLeak(t, []byte(res.stdout), []byte(res.stderr))
	return res
}

// snapshot is every file's bytes, to see what a command changed.
func (r *sealRepo) snapshot(t *testing.T, rels ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, p := range rels {
		if r.exists(p) {
			out[p] = string(r.ReadFile(p))
		}
	}
	return out
}

var rekeyWatched = []string{host2Minted, host2Minted + ".mint", host2Sealed, host2Sealed + ".seal", host1Minted,
	labMinted, ".sops.yaml", ".sops.yaml.sig", ".mintmark/policy.yaml", ".mintmark/policy.yaml.sig"}

// changed lists the watched files whose bytes differ from before.
func changed(before, after map[string]string) []string {
	var out []string
	for _, p := range rekeyWatched {
		if before[p] != after[p] {
			out = append(out, p)
		}
	}
	return out
}

// TestRekey_US5_1_ReplaceHostKey: scenario 1 and 2: replacing app-host-02's key re-keys exactly
// its files, re-seals the sealed YAML file, signs .sops.yaml only, passes verify and ends with
// the F82 and F67 reminders; a second run changes nothing.
func TestRekey_US5_1_ReplaceHostKey(t *testing.T) {
	r := rekeyRepo(t)
	_, b2 := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{b2, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	before := r.snapshot(t, rekeyWatched...)

	dry := r.rekey(t, "--dry-run")
	if dry.code != 0 || !strings.Contains(dry.stdout, "Dry run") || len(changed(before, r.snapshot(t, rekeyWatched...))) != 0 {
		t.Fatalf("dry run: exit %d, changed %v:\n%s%s", dry.code, changed(before, r.snapshot(t, rekeyWatched...)), dry.stdout, dry.stderr)
	}

	res := r.rekey(t, "--yes")
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	for _, want := range []string{"app-host-02: 1 file minted, 1 file sealed", "    + age1pq", "    - age1pq",
		"updatekeys  " + host2Minted, "updatekeys  " + host2Sealed, "reseal      " + host2Sealed,
		"signed .sops.yaml", "signed .mintmark/policy.yaml", "verified:", "until it loads the new .sops.yaml", "Git history"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, res.stdout)
		}
	}
	got := changed(before, r.snapshot(t, rekeyWatched...))
	// F86: signing .sops.yaml signs the policy too, with the next serial and the new hash.
	want := []string{host2Minted, host2Sealed, host2Sealed + ".seal", ".sops.yaml.sig", ".mintmark/policy.yaml", ".mintmark/policy.yaml.sig"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("changed %v, want %v", got, want)
	}
	r.checkSealByHand(t, host2Sealed)

	before = r.snapshot(t, rekeyWatched...)
	again := r.rekey(t, "--yes")
	if again.code != 0 || !strings.Contains(again.stdout, "nothing to re-key") || len(changed(before, r.snapshot(t, rekeyWatched...))) != 0 {
		t.Errorf("second run: exit %d:\n%s%s", again.code, again.stdout, again.stderr)
	}
}

// TestRekey_US5_2a_InlineHost: scenario 2a: lab-host's new key in both the policy and
// .sops.yaml: the plan names both, both are signed, and verify's check 8 passes.
func TestRekey_US5_2a_InlineHost(t *testing.T) {
	r := rekeyRepo(t)
	_, lab2 := testkit.NewAgeKey(t, true)
	r.WritePolicy(strings.Replace(r.policy(), r.lab, lab2, 1))
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r.b, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{lab2, r.op}},
	)
	res := r.rekey(t, "--yes")
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	for _, want := range []string{"sign        .sops.yaml", "sign        .mintmark/policy.yaml", "lab-host: 1 file minted",
		"signed .sops.yaml", "signed .mintmark/policy.yaml", "updatekeys  " + labMinted} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, res.stdout)
		}
	}
	v := testkit.Verify(t, r.Dir)
	if v.Code != 0 || !strings.Contains(string(v.Stdout), "policy signed by alice") {
		t.Errorf("verify:\n%s", v.Stdout)
	}
}

// TestRekey_US5_3_PolicyFails: scenario 3: a .sops.yaml that fails policy check (two hosts
// identical) signs and re-keys nothing.
func TestRekey_US5_3_PolicyFails(t *testing.T) {
	r := rekeyRepo(t)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	before := r.snapshot(t, rekeyWatched...)
	res := r.rekey(t, "--yes")
	if res.code != 1 || !strings.Contains(res.stdout, "check 6") || !strings.Contains(res.stderr, "Nothing was signed or re-keyed") {
		t.Errorf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	if r.snapshot(t, ".sops.yaml.sig")[".sops.yaml.sig"] != before[".sops.yaml.sig"] || r.snapshot(t, host2Minted)[host2Minted] != before[host2Minted] {
		t.Error("a failing policy check still signed or re-keyed")
	}
}

// TestRekey_StaleSealWithoutCopy: a sealed file whose seal does not match and that has no
// pending copy stops the command, naming the file, before anything is changed (research R10).
func TestRekey_StaleSealWithoutCopy(t *testing.T) {
	r := rekeyRepo(t)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	testkit.EncryptAs(t, r.Repo, host2Sealed, "yaml", []byte("smtp_password: "+testkit.Canary("other")+"\n"))
	before := r.snapshot(t, rekeyWatched...)
	res := r.rekey(t, "--yes")
	if res.code != 1 || !strings.Contains(res.stderr, host2Sealed) || !strings.Contains(res.stderr, "mintmark seal") {
		t.Errorf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	if got := changed(before, r.snapshot(t, rekeyWatched...)); len(got) != 0 {
		t.Errorf("changed %v", got)
	}
}

// TestRekey_Review_UntrustedSeal: review finding: a sealed YAML file whose seal was made by a key
// that is not an operator's is refused, not re-sealed with the operator's key, and nothing changes.
func TestRekey_Review_UntrustedSeal(t *testing.T) {
	r := rekeyRepo(t)
	stranger := testkit.NewOperatorKey(t)
	testkit.Seal(t, r.Repo, host2Sealed, stranger.Signer(), testkit.SealFields{SealedBy: "alice"})
	_, b2 := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{b2, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	before := r.snapshot(t, rekeyWatched...)
	res := r.rekey(t, "--yes")
	if res.code != 1 || !strings.Contains(res.stderr, host2Sealed+": its seal's signature does not verify") {
		t.Errorf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	if got := changed(before, r.snapshot(t, rekeyWatched...)); len(got) != 0 {
		t.Errorf("changed %v", got)
	}
}

// TestRekey_US7_AC3_ServerCheck: rekey --server ends by asking the minter what it has loaded:
// before the minter reloads, .sops.yaml is out of date and the F82 reminder stands; after, a
// second rekey (nothing to re-key) says it is up to date, with no reminder. An unreachable
// minter is a warning, and the re-key's exit status is unchanged.
func TestRekey_US7_AC3_ServerCheck(t *testing.T) {
	r := rekeyRepo(t)
	m := newFakeMinter(t)
	oldPol, oldSops := fileSHA(t, r.Path(".mintmark/policy.yaml")), fileSHA(t, r.Path(".sops.yaml"))
	m.set(200, readyzBody(true, 1, oldPol, oldSops))
	_, b2 := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{b2, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	res := r.rekey(t, "--yes", "--server", m.srv.URL)
	wantCode(t, res, exitOK, "rekey before the reload")
	wantOut(t, res, "rekey before the reload", "The minter (--server):", ".sops.yaml:  OUT OF DATE", "policy:      OUT OF DATE",
		"still encrypts to the old recipients")
	if n := strings.Count(res.stdout, "Updating the minter after a re-key"); n != 1 {
		t.Errorf("the runbook is named %d times, want once (the report's verdict and the reminder fold into one):\n%s", n, res.stdout)
	}

	// The minter loads the new files.
	m.set(200, readyzBody(true, 2, fileSHA(t, r.Path(".mintmark/policy.yaml")), fileSHA(t, r.Path(".sops.yaml"))))
	res = r.rekey(t, "--yes", "--server", m.srv.URL)
	wantCode(t, res, exitOK, "rekey after the reload")
	wantOut(t, res, "rekey after the reload", "nothing to re-key", ".sops.yaml:  up to date", "ready and has loaded")
	if strings.Contains(res.stdout, "still encrypts") {
		t.Errorf("the reminder stands though the minter is up to date:\n%s", res.stdout)
	}

	// Unreachable: a warning, and the reminder; the exit status is the re-key's.
	url := m.srv.URL
	m.srv.Close()
	res = r.rekey(t, "--yes", "--server", url)
	wantCode(t, res, exitOK, "rekey with the minter down")
	wantOut(t, res, "rekey with the minter down", "warning: could not check the minter", "still encrypts")

	// Plain http:// to another machine is refused before anything is done.
	res = r.rekey(t, "--yes", "--server", "http://mint.example.com")
	wantCode(t, res, exitCannotRun, "rekey --server http://")
	wantCode(t, r.rekey(t, "--yes", "--allow-http"), exitCannotRun, "--allow-http alone")
	wantCode(t, r.rekey(t, "--yes", "--ca-file", "ca.pem"), exitCannotRun, "--ca-file alone")
	// Review L1: a bad --ca-file is a usage error before anything is done, not a warning after
	// the re-key.
	res = r.rekey(t, "--yes", "--server", "https://mint.invalid:1", "--ca-file", filepath.Join(t.TempDir(), "typo.pem"))
	wantCode(t, res, exitCannotRun, "missing --ca-file")
	wantOut(t, res, "missing --ca-file", "cannot read the CA file", "usage:")
	if strings.Contains(res.stdout, "re-key") || strings.Contains(res.all(), "could not check the minter") {
		t.Errorf("a bad --ca-file let rekey run:\n%s", res.all())
	}

	// Issue #31: MINTMARK_ALLOW_HTTP=1 allows it for the environment, with the warning; any
	// other value is a usage error naming the variable, before anything is done.
	t.Setenv("MINTMARK_ALLOW_HTTP", "yes")
	res = r.rekey(t, "--yes", "--server", "http://mint.invalid:1")
	wantCode(t, res, exitCannotRun, "MINTMARK_ALLOW_HTTP=yes")
	wantOut(t, res, "MINTMARK_ALLOW_HTTP=yes", "MINTMARK_ALLOW_HTTP must be unset or exactly 1")
	t.Setenv("MINTMARK_ALLOW_HTTP", "1")
	res = r.rekey(t, "--yes", "--server", "http://mint.invalid:1")
	wantCode(t, res, exitOK, "MINTMARK_ALLOW_HTTP=1")
	wantOut(t, res, "MINTMARK_ALLOW_HTTP=1", "warning: MINTMARK_ALLOW_HTTP=1: checking mint.invalid:1 over plain http://",
		"warning: could not check the minter")
}
