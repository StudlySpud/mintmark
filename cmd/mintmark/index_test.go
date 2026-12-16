package main

import (
	"os"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// index runs mintmark index on folders named as in a shell, from the working directory.
func (r *sealRepo) index(t *testing.T, folders ...string) result {
	t.Helper()
	args := []string{"index", "--repo", r.Dir}
	for _, f := range folders {
		args = append(args, r.Path(f))
	}
	res := mm(t, args...)
	testkit.CheckNoLeak(t, []byte(res.stdout), []byte(res.stderr))
	return res
}

// indexLines is the index at p as path -> hash.
func (r *sealRepo) indexLines(t *testing.T, p string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, l := range strings.Split(strings.TrimSuffix(string(r.ReadFile(p)), "\n"), "\n") {
		if l == "" {
			continue
		}
		path, hash, ok := strings.Cut(l, " ")
		if !ok {
			t.Fatalf("%s: malformed line %q", p, l)
		}
		out[path] = hash
	}
	return out
}

func wantVerify(t *testing.T, dir string, code int, contains ...string) {
	t.Helper()
	v := testkit.Verify(t, dir)
	if v.Code != code {
		t.Fatalf("verify: exit %d, want %d:\n%s", v.Code, code, v.Stdout)
	}
	for _, c := range contains {
		if !strings.Contains(string(v.Stdout), c) {
			t.Errorf("verify output lacks %q:\n%s", c, v.Stdout)
		}
	}
}

const (
	host2Index = "hosts/app-host-02/mintmark.index"
	host1Index = "hosts/app-host-01/mintmark.index"
)

// TestIndex_US5_Command: mintmark index with a folder creates its index, listing every secret
// file under it; run again it is up to date; with no folder it rewrites every index, repairing
// one edited by hand that verify's check 11 refused; nesting, a missing folder and a repository
// with no index are refused, and nothing is written.
func TestIndex_US5_Command(t *testing.T) {
	r := rekeyRepo(t)

	none := r.index(t)
	wantCode(t, none, exitCannotRun, "index with no index in the repository")
	wantOut(t, none, "no-index hint", "name the folder")

	res := r.index(t, "hosts/app-host-02")
	wantCode(t, res, exitOK, "index hosts/app-host-02")
	wantOut(t, res, "index output", "updated "+host2Index)
	got := r.indexLines(t, host2Index)
	if len(got) != 2 || got["secrets/myapp/MYAPP_API_KEY.env.sops"] == "" || got["hand/config.yaml"] == "" {
		t.Errorf("index lines: %v", got)
	}
	wantVerify(t, r.Dir, 0)

	again := r.index(t, "hosts/app-host-02")
	wantCode(t, again, exitOK, "second index")
	wantOut(t, again, "second index output", host2Index+" is up to date")

	// An index edited by hand fails check 11, and mintmark index with no folder repairs it.
	good := r.ReadFile(host2Index)
	r.WriteFile(host2Index, []byte(strings.Replace(string(good), "hand/config.yaml", "hand/other.yaml", 1)))
	wantVerify(t, r.Dir, 1, "mintmark index hosts/app-host-02")
	wantCode(t, r.index(t), exitOK, "index with no folder")
	if string(r.ReadFile(host2Index)) != string(good) {
		t.Errorf("not repaired:\n%s", r.ReadFile(host2Index))
	}
	wantVerify(t, r.Dir, 0)

	// An index inside another's folder is refused, and not written.
	nested := r.index(t, "hosts/app-host-02/hand")
	wantCode(t, nested, exitFailed, "nested index")
	wantOut(t, nested, "nested refusal", "an index's folder holds no other index")
	if r.exists("hosts/app-host-02/hand/mintmark.index") {
		t.Error("the nested index was written")
	}
	wantCode(t, r.index(t, "hosts/app-host-09"), exitCannotRun, "a missing folder")
}

// TestIndex_US5_AC2_Rekey: re-keying a host of dotenv files leaves its index byte-for-byte
// unchanged, so the deploy tool does not redeploy; re-keying a host with a sealed YAML file
// changes only that file's line (its whole-file hash), and verify passes.
func TestIndex_US5_AC2_Rekey(t *testing.T) {
	r := rekeyRepo(t)
	wantCode(t, r.index(t, "hosts/app-host-01", "hosts/app-host-02"), exitOK, "index")
	idx1, idx2 := string(r.ReadFile(host1Index)), r.indexLines(t, host2Index)

	_, a2 := testkit.NewAgeKey(t, true)
	_, b2 := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{a2, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{b2, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	res := r.rekey(t, "--yes")
	wantCode(t, res, exitOK, "rekey")
	if !strings.Contains(string(r.ReadFile(host1Minted)), a2) {
		t.Fatal("app-host-01's file was not re-keyed")
	}
	if string(r.ReadFile(host1Index)) != idx1 {
		t.Errorf("re-keying dotenv files changed their index:\n%s", r.ReadFile(host1Index))
	}
	if strings.Contains(res.stdout, "updated "+host1Index) {
		t.Errorf("rekey says it updated %s:\n%s", host1Index, res.stdout)
	}
	got := r.indexLines(t, host2Index)
	if got["secrets/myapp/MYAPP_API_KEY.env.sops"] != idx2["secrets/myapp/MYAPP_API_KEY.env.sops"] {
		t.Error("the dotenv file's line changed on re-key")
	}
	if got["hand/config.yaml"] == idx2["hand/config.yaml"] {
		t.Error("the re-keyed YAML file's line did not change")
	}
	wantOut(t, res, "rekey output", "updated "+host2Index)
	wantVerify(t, r.Dir, 0)
}

// TestIndex_US5_AC1_Move: a move takes its files out of the source host's index and into the
// destination's, which is made where the destination has none, in the same place relative to
// the files; verify passes.
func TestIndex_US5_AC1_Move(t *testing.T) {
	r := moveRepo(t)
	src := "hosts/app-host-01/secrets/mintmark.index"
	dst := "hosts/app-host-02/secrets/mintmark.index"
	wantCode(t, r.index(t, "hosts/app-host-01/secrets"), exitOK, "index")
	before := r.indexLines(t, src)
	if len(before) != 2 {
		t.Fatalf("source index: %v", before)
	}
	res := r.move(t, "--yes", r.Path(strings.TrimSuffix(svc1, "/")), "--to", "app-host-02")
	wantCode(t, res, exitOK, "move")
	wantOut(t, res, "move output", "updated "+src, "updated "+dst)
	if got := r.ReadFile(src); len(got) != 0 {
		t.Errorf("source index still lists files:\n%s", got)
	}
	after := r.indexLines(t, dst)
	for p, h := range before {
		if after[p] != h {
			t.Errorf("destination index line for %s: %q, want %q (dotenv hash survives the re-key)", p, after[p], h)
		}
	}
	if len(after) != len(before) {
		t.Errorf("destination index: %v", after)
	}
	wantVerify(t, r.Dir, 0)
}

// TestIndex_US5_AC1_EditAndSeal: an edit that changes a hand-written file updates its line;
// sealing a new hand-written file adds it; verify passes after each.
func TestIndex_US5_AC1_EditAndSeal(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "mail.env.sops"
	r.handDotenv(t, p, "SMTP_PASSWORD")
	testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	wantCode(t, r.index(t, "hosts/app-host-01"), exitOK, "index")
	line := r.indexLines(t, host1Index)["hand/mail.env.sops"]
	if line == "" {
		t.Fatalf("index lacks the file:\n%s", r.ReadFile(host1Index))
	}

	res := r.editPTY(t, []byte("SMTP_PASSWORD="+testkit.Canary("new")+"\n"), true, p)
	if res.ExitCode != 0 || !strings.Contains(string(res.Transcript), "updated "+host1Index) {
		t.Fatalf("edit: exit %d\n%s", res.ExitCode, res.Transcript)
	}
	if got := r.indexLines(t, host1Index)["hand/mail.env.sops"]; got == line || got == "" {
		t.Errorf("edit left the line %q (was %q)", got, line)
	}
	wantVerify(t, r.Dir, 0)

	q := sealHost + "vendor.env.sops"
	r.handDotenv(t, q, "VENDOR_KEY")
	wantVerify(t, r.Dir, 1) // neither sealed nor indexed
	sealed := r.seal(t, r.Path(q))
	wantCode(t, sealed, exitOK, "seal")
	wantOut(t, sealed, "seal output", "updated "+host1Index)
	if r.indexLines(t, host1Index)["hand/vendor.env.sops"] == "" {
		t.Errorf("seal did not add the file:\n%s", r.ReadFile(host1Index))
	}
	wantVerify(t, r.Dir, 0)
	if _, err := os.Stat(r.Path("hosts/app-host-01/hand/mintmark.index")); err == nil {
		t.Error("an index was made where none was asked for")
	}
}

// TestIndex_Review_L2_MoveRefusesNesting: a move whose destination index would hold another
// index is refused before anything moves.
func TestIndex_Review_L2_MoveRefusesNesting(t *testing.T) {
	r := moveRepo(t)
	wantCode(t, r.index(t, "hosts/app-host-01/secrets"), exitOK, "index")
	r.WriteFile("hosts/app-host-02/secrets/other/mintmark.index", nil)
	res := r.move(t, "--yes", r.Path(strings.TrimSuffix(svc1, "/")), "--to", "app-host-02")
	wantCode(t, res, exitFailed, "move")
	wantOut(t, res, "nesting refusal", "hosts/app-host-02/secrets/other/mintmark.index inside the folder of hosts/app-host-02/secrets/mintmark.index", "Nothing was moved.")
	if !r.exists(svc1+"MYAPP_DATA_KEY.env.sops") || r.exists("hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops") ||
		r.exists("hosts/app-host-02/secrets/mintmark.index") {
		t.Error("files moved or an index was made before the refusal")
	}
}

// TestIndex_Review_M1_UnlistablePath: mintmark index refuses a folder holding a secret file whose
// path it cannot list, naming the file and how to rename it, and writes nothing.
func TestIndex_Review_M1_UnlistablePath(t *testing.T) {
	r := newSealRepo(t)
	t.Setenv("SOPS_AGE_KEY_FILE", r.opAge)
	odd := "hosts/app-host-01/hand/my app/config.yaml"
	testkit.EncryptAs(t, r.Repo, odd, "yaml", []byte("k: "+testkit.Canary("y")+"\n"))
	testkit.Seal(t, r.Repo, odd, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
	res := r.index(t, "hosts/app-host-01")
	wantCode(t, res, exitFailed, "index")
	wantOut(t, res, "rename hint", odd, "Rename it")
	if r.exists(host1Index) {
		t.Error("an index was written")
	}
}
