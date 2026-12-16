package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/ledger"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// renderHost is a repository for app-host-01 encrypted to a throwaway host's key, with the
// minter's and the operator's keys pinned on that host, outside the repository.
type renderHost struct {
	r    *testkit.Repo
	h    *testkit.HostKeys
	key  string // the minter's signing key
	op   testkit.OperatorKey
	out  string // where the .env goes
	vals map[string]string
}

const renderDir = "hosts/app-host-01"

func newRenderHost(t *testing.T) *renderHost {
	t.Helper()
	e := &renderHost{r: testkit.NewRepo(t), h: testkit.NewHostKeys(t), op: testkit.NewOperatorKey(t), vals: map[string]string{}}
	var pub string
	e.key, pub = testkit.NewSigningKey(t)
	e.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{e.h.Recipient}})
	e.r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", pub))
	e.r.WriteOperatorSigners(testkit.OperatorSigner(e.op.PublicKey))
	testkit.SignFile(t, e.r, ".sops.yaml", e.op.Signer(), testkit.NSSops)
	e.h.Pin([]string{testkit.AllowedSigner("mint-01", pub)}, []string{testkit.OperatorSigner(e.op.PublicKey)})
	e.out = filepath.Join(t.TempDir(), "app.env")
	return e
}

// mint writes a minted file for NAME of service svc with its receipt.
func (e *renderHost) mint(t *testing.T, svc, name, rotation string) string {
	t.Helper()
	p := renderDir + "/secrets/" + svc + "/" + name + ".env.sops"
	v := testkit.Canary(name)
	e.vals[name] = v
	testkit.Encrypt(t, e.r, p, name, v)
	testkit.Mint(t, e.r, p, e.key, testkit.Fields{Name: name, Service: svc, MintedFor: "app-host-01", Rotation: rotation})
	return p
}

// sealed writes a hand-written dotenv file with the given names, sealed by the operator.
func (e *renderHost) sealed(t *testing.T, p string, names ...string) {
	t.Helper()
	var lines []string
	for _, n := range names {
		v := testkit.Canary(n)
		e.vals[n] = v
		lines = append(lines, n+"="+v)
	}
	testkit.EncryptLines(t, e.r, p, lines...)
	testkit.Seal(t, e.r, p, e.op.Signer(), testkit.SealFields{})
}

func (e *renderHost) render(t *testing.T, args ...string) testkit.Result {
	t.Helper()
	return e.h.Render(t, e.r.Dir, append([]string{"--dir", renderDir, "--out", e.out}, args...)...)
}

// env reads the .env as NAME -> value.
func (e *renderHost) env(t *testing.T) map[string]string {
	t.Helper()
	b, err := os.ReadFile(e.out)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		k, v, _ := strings.Cut(l, "=")
		m[k] = v
	}
	return m
}

// TestRender_US2_AC1: minted and sealed files under a host folder render every variable into one
// .env, mode 0600, LF, values exactly as encrypted; the ledger records them; a second render says
// unchanged.
func TestRender_US2_AC1(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_DB_KEY", "forbidden")
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	e.sealed(t, renderDir+"/mail.env.sops", "SMTP_PASSWORD", "SMTP_USER")
	res := e.render(t, "--init-ledger")
	if res.Code != 0 {
		t.Fatalf("exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	if !strings.Contains(string(res.Stdout), "wrote "+e.out+" (4 variables)") || !strings.Contains(string(res.Stdout), "new") {
		t.Errorf("stdout:\n%s", res.Stdout)
	}
	got := e.env(t)
	if len(got) != 4 {
		t.Fatalf(".env has %d variables, want 4", len(got))
	}
	for n, v := range e.vals {
		if got[n] != v {
			t.Errorf("%s not rendered as encrypted", n)
		}
	}
	b, _ := os.ReadFile(e.out)
	if strings.Contains(string(b), "\r") {
		t.Error(".env holds a carriage return")
	}
	if fi, _ := os.Stat(e.out); fi.Mode().Perm() != 0o600 {
		t.Errorf(".env mode %v", fi.Mode().Perm())
	}
	var l struct {
		Version int `json:"version"`
		Entries []struct {
			Kind, Name, Path, Status, How string
		} `json:"entries"`
	}
	lb, _ := os.ReadFile(e.h.Ledger)
	if err := json.Unmarshal(lb, &l); err != nil || l.Version != 1 || len(l.Entries) != 3 {
		t.Fatalf("ledger %v:\n%s", err, lb)
	}
	if fi, _ := os.Stat(e.h.Ledger); fi.Mode().Perm() != 0o600 {
		t.Errorf("ledger mode %v", fi.Mode().Perm())
	}
	again := e.render(t)
	if again.Code != 0 || strings.Count(string(again.Stdout), "unchanged") != 3 {
		t.Errorf("second render: exit %d\n%s%s", again.Code, again.Stdout, again.Stderr)
	}
	if lb2, _ := os.ReadFile(e.h.Ledger); string(lb2) != string(lb) {
		t.Errorf("an unchanged render changed the ledger:\n%s\n%s", lb, lb2)
	}
}

// TestRender_US2_AC7_Ledger: no ledger without --init-ledger is exit 2 and writes nothing; a
// broken ledger is exit 2; --init-ledger with a ledger present is noted and ignored.
func TestRender_US2_AC7_Ledger(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	res := e.render(t)
	if res.Code != 2 || !strings.Contains(string(res.Stderr), "--init-ledger") {
		t.Fatalf("no ledger: exit %d\n%s", res.Code, res.Stderr)
	}
	if _, err := os.Stat(e.out); err == nil {
		t.Error("a .env was written")
	}
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("init: exit %d\n%s", res.Code, res.Stderr)
	}
	if res := e.render(t, "--init-ledger"); res.Code != 0 || !strings.Contains(string(res.Stderr), "--init-ledger ignored") {
		t.Errorf("init again: exit %d\n%s", res.Code, res.Stderr)
	}
	os.WriteFile(e.h.Ledger, []byte(`{"version":1,"entries":[],"accepted_by_hand":[],"extra":1}`), 0o600)
	if res := e.render(t); res.Code != 2 || !strings.Contains(string(res.Stderr), "unknown field") {
		t.Errorf("broken ledger: exit %d\n%s", res.Code, res.Stderr)
	}
}

// TestRender_US2_AC2_Refused: a verify failure (a tampered file, a receipt signed by an unpinned
// key) is exit 1 with the .env and ledger as they were and no temporary file.
func TestRender_US2_AC2_Refused(t *testing.T) {
	e := newRenderHost(t)
	p := e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	envBefore, _ := os.ReadFile(e.out)
	ledgerBefore, _ := os.ReadFile(e.h.Ledger)
	for name, change := range map[string]func(){
		"content changed without a receipt": func() {
			testkit.Encrypt(t, e.r, p, "MYAPP_JWT_SECRET", testkit.Canary("other"))
		},
		"receipt by an unpinned key": func() {
			k, _ := testkit.NewSigningKey(t)
			testkit.Encrypt(t, e.r, p, "MYAPP_JWT_SECRET", testkit.Canary("other"))
			testkit.Mint(t, e.r, p, k, testkit.Fields{Name: "MYAPP_JWT_SECRET", MintedFor: "app-host-01"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			change()
			res := e.render(t)
			if res.Code != 1 || !strings.Contains(string(res.Stderr), "nothing was written") {
				t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
			}
			if b, _ := os.ReadFile(e.out); string(b) != string(envBefore) {
				t.Error("the .env changed")
			}
			if b, _ := os.ReadFile(e.h.Ledger); string(b) != string(ledgerBefore) {
				t.Error("the ledger changed")
			}
			ents, _ := os.ReadDir(filepath.Dir(e.out))
			for _, d := range ents {
				if strings.Contains(d.Name(), "mintmark-tmp") {
					t.Errorf("temporary file left: %s", d.Name())
				}
			}
		})
	}
}

// TestRender_US2_AC4_AC5_Scope: --service renders only that service's minted files plus each
// --include; a name in two files is refused naming both.
func TestRender_US2_AC4_AC5_Scope(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	e.mint(t, "other", "OTHER_KEY", "allowed")
	e.sealed(t, renderDir+"/mail.env.sops", "SMTP_PASSWORD")
	res := e.render(t, "--init-ledger", "--service", "myapp", "--include", filepath.Join(e.r.Dir, renderDir, "mail.env.sops"))
	if res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	got := e.env(t)
	if _, ok := got["OTHER_KEY"]; ok || len(got) != 2 {
		t.Errorf(".env holds %v", keys(got))
	}
	e.sealed(t, renderDir+"/dup.env.sops", "MYAPP_JWT_SECRET")
	res = e.render(t)
	if out := string(res.Stderr); res.Code != 1 || !strings.Contains(out, "dup.env.sops") || !strings.Contains(out, "MYAPP_JWT_SECRET.env.sops") {
		t.Errorf("duplicate: exit %d\n%s", res.Code, res.Stderr)
	}
}

// TestRender_US2_AC6_Sops: a host whose age key cannot decrypt is exit 2 naming the file.
func TestRender_US2_AC6_Sops(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	other, _ := testkit.NewAgeKey(t, true)
	e.h.AgeKeyFile = other
	res := e.render(t, "--init-ledger")
	if res.Code != 2 || !strings.Contains(string(res.Stderr), "sops decrypt") {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	if _, err := os.Stat(e.h.Ledger); err == nil {
		t.Error("a ledger was written")
	}
}

// TestRender_US2_AC8_Concurrent: two renders at once both finish, one after the other.
func TestRender_US2_AC8_Concurrent(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = e.render(t).Code
		}()
	}
	wg.Wait()
	if codes[0] != 0 || codes[1] != 0 {
		t.Errorf("exit codes %v", codes)
	}
}

// TestRender_Refusals: pinned files inside the repository, a symlinked --out, and a lock held
// past --lock-timeout are exit 2.
func TestRender_Refusals(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	in := testkit.RunEnv(t, e.r.Dir, []string{"SOPS_AGE_KEY_FILE=" + e.h.AgeKeyFile}, "render", "--dir", renderDir, "--out", e.out,
		"--allowed-signers", e.r.Path(".mintmark/allowed_signers"), "--operator-signers", e.h.OperatorSigners,
		"--ledger", e.h.Ledger, "--init-ledger")
	if in.Code != 2 || !strings.Contains(string(in.Stderr), "inside the repository") {
		t.Errorf("pinned file in the repository: exit %d\n%s", in.Code, in.Stderr)
	}
	link := filepath.Join(t.TempDir(), "link.env")
	os.Symlink(e.out, link)
	res := e.h.Render(t, e.r.Dir, "--dir", renderDir, "--out", link, "--init-ledger")
	if res.Code != 2 || !strings.Contains(string(res.Stderr), "symbolic link") {
		t.Errorf("symlinked --out: exit %d\n%s", res.Code, res.Stderr)
	}
}

// TestRender_US2_AC3_YAML: a sealed encrypted YAML file under the folder is verified (a broken
// seal refuses the render) but not decrypted: none of its values reach the .env.
func TestRender_US2_AC3_YAML(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	p := renderDir + "/config.sops.yaml"
	v := testkit.Canary("yaml")
	testkit.EncryptAs(t, e.r, p, "yaml", []byte("db:\n    password: "+v+"\n"))
	testkit.Seal(t, e.r, p, e.op.Signer(), testkit.SealFields{})
	res := e.render(t, "--init-ledger")
	if res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	b, _ := os.ReadFile(e.out)
	if strings.Contains(string(b), v) || len(e.env(t)) != 1 {
		t.Errorf(".env holds %v", keys(e.env(t)))
	}
	data := e.r.ReadFile(p)
	e.r.WriteFile(p, append(data, []byte("# changed\n")...))
	if res := e.render(t); res.Code != 1 || !strings.Contains(string(res.Stderr), "config.sops.yaml") {
		t.Errorf("changed YAML: exit %d\n%s", res.Code, res.Stderr)
	}
}

// TestRender_LockTimeout_Include: a lock held past --lock-timeout is exit 2 naming the lock file
// and holder; --include without --service, or naming a minted or missing file, is exit 2.
func TestRender_LockTimeout_Include(t *testing.T) {
	e := newRenderHost(t)
	m := e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	l, err := ledger.TakeLock(e.h.Ledger, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res := e.render(t, "--init-ledger", "--lock-timeout", "1s")
	l.Unlock()
	if out := string(res.Stderr); res.Code != 2 || !strings.Contains(out, e.h.Ledger+".lock") || !strings.Contains(out, "held by process") {
		t.Errorf("held lock: exit %d\n%s", res.Code, res.Stderr)
	}
	if _, err := os.Stat(e.out); err == nil {
		t.Error(".env written while the lock was held")
	}
	for name, args := range map[string][]string{
		"no service":  {"--include", filepath.Join(e.r.Dir, m)},
		"minted file": {"--service", "myapp", "--include", filepath.Join(e.r.Dir, m)},
		"missing":     {"--service", "myapp", "--include", filepath.Join(e.r.Dir, renderDir, "nothing.env.sops")},
		"bad timeout": {"--lock-timeout", "11m"},
	} {
		res := e.render(t, append([]string{"--init-ledger"}, args...)...)
		if res.Code != 2 {
			t.Errorf("%s: exit %d\n%s", name, res.Code, res.Stderr)
		}
	}
}

// TestRender_Review5_M1_Swap: a file swapped between verify and decrypt (here by a stand-in sops
// that replaces it, then runs the real one) never reaches the .env: render decrypts the bytes it
// verified. The swapped file is encrypted to the host's public key with a value the minter
// never made.
func TestRender_Review5_M1_Swap(t *testing.T) {
	e := newRenderHost(t)
	p := e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	evil := testkit.Canary("swapped")
	testkit.Encrypt(t, e.r, renderDir+"/swap.env.sops", "MYAPP_JWT_SECRET", evil)
	swap := filepath.Join(t.TempDir(), "swap")
	os.WriteFile(swap, e.r.ReadFile(renderDir+"/swap.env.sops"), 0o600)
	os.Remove(e.r.Path(renderDir + "/swap.env.sops"))
	real, err := exec.LookPath("sops")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	script := "#!/bin/sh\ncp '" + swap + "' '" + e.r.Path(p) + "'\nexec '" + real + "' \"$@\"\n"
	os.WriteFile(filepath.Join(bin, "sops"), []byte(script), 0o755)
	e.h.Env = []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}
	res := e.render(t, "--init-ledger")
	if res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	if got := e.env(t)["MYAPP_JWT_SECRET"]; got != e.vals["MYAPP_JWT_SECRET"] {
		t.Fatal("the .env holds a value other than the verified file's (the swapped file was decrypted)")
	}
}

// TestRender_Review5_M2_OutInRepo: an --out inside the checkout that Git does not ignore is
// refused before anything is done; once ignored, render works and keeps working.
func TestRender_Review5_M2_OutInRepo(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	e.out = e.r.Path(renderDir + "/.env")
	res := e.render(t, "--init-ledger")
	if out := string(res.Stderr); res.Code != 2 || !strings.Contains(out, "not ignored by Git") || !strings.Contains(out, ".gitignore") {
		t.Fatalf("not ignored: exit %d\n%s", res.Code, res.Stderr)
	}
	if _, err := os.Stat(e.h.Ledger); err == nil {
		t.Error("a ledger was written")
	}
	e.r.WriteFile(".gitignore", []byte(".env\n"))
	// The temporary file beside it must be ignored too (phase 9 re-review R-J1).
	res = e.render(t, "--init-ledger")
	if out := string(res.Stderr); res.Code != 2 || !strings.Contains(out, "temporary file") ||
		!strings.Contains(out, "add this line to .gitignore: *.mintmark-tmp-*") {
		t.Fatalf("temporary file not ignored: exit %d\n%s", res.Code, res.Stderr)
	}
	if _, err := os.Stat(e.h.Ledger); err == nil {
		t.Error("a ledger was written")
	}
	e.r.WriteFile(".gitignore", []byte(".env\n*.mintmark-tmp-*\n"))
	for i := range 2 {
		if res := e.render(t, "--init-ledger"); res.Code != 0 {
			t.Fatalf("ignored, render %d: exit %d\n%s", i+1, res.Code, res.Stderr)
		}
	}
}

// TestRender_Review5_L2_Duplicate: two files encrypted to different recipient sets (so verify's
// own duplicate check does not apply) defining one name: render refuses, naming both.
func TestRender_Review5_L2_Duplicate(t *testing.T) {
	e := newRenderHost(t)
	_, other := testkit.NewAgeKey(t, true)
	e.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/extra/`, Age: []string{e.h.Recipient, other}},
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{e.h.Recipient}})
	testkit.SignFile(t, e.r, ".sops.yaml", e.op.Signer(), testkit.NSSops)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	e.sealed(t, renderDir+"/extra/dup.env.sops", "MYAPP_JWT_SECRET")
	res := e.render(t, "--init-ledger")
	out := string(res.Stderr)
	if res.Code != 1 || !strings.Contains(out, "is defined in both") || !strings.Contains(out, "dup.env.sops") || !strings.Contains(out, "MYAPP_JWT_SECRET.env.sops") {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	if _, err := os.Stat(e.out); err == nil {
		t.Error(".env written")
	}
}

// TestRender_Review5_L4_LedgerFolder: a missing ledger folder is exit 2 naming it; with
// --init-ledger render creates it, mode 0700.
func TestRender_Review5_L4_LedgerFolder(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	dir := filepath.Join(e.h.Dir, "var", "lib", "mintmark")
	e.h.Ledger = filepath.Join(dir, "ledger.json")
	res := e.render(t)
	if out := string(res.Stderr); res.Code != 2 || !strings.Contains(out, dir+" does not exist") || !strings.Contains(out, "--init-ledger") {
		t.Fatalf("missing folder: exit %d\n%s", res.Code, res.Stderr)
	}
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("--init-ledger: exit %d\n%s", res.Code, res.Stderr)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("ledger folder: %v %v", fi, err)
	}
}

// TestRender_Rereview5_L2_Names: decrypted output whose names differ from the verified file's
// (a stand-in sops here) is refused, exit 1, naming both lists, and nothing is written.
func TestRender_Rereview5_L2_Names(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "sops"), []byte("#!/bin/sh\ncat >/dev/null\necho OTHER_NAME=abcdefgh\n"), 0o755)
	e.h.Env = []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}
	res := e.render(t, "--init-ledger")
	out := string(res.Stderr)
	if res.Code != 1 || !strings.Contains(out, "defines OTHER_NAME") || !strings.Contains(out, "names MYAPP_JWT_SECRET") {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	for _, f := range []string{e.out, e.h.Ledger} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s written", f)
		}
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestRender_Rereview9b_M1_RelativeOut: a relative --out is judged from the folder render runs
// in, as the Komodo pre-deploy command runs it (--dir .. --out mintmark.env from the app's
// folder): an app folder's own .gitignore covering it passes, and root lines anchored at the top
// (/mintmark.env), which do not cover the real file, are refused.
func TestRender_Rereview9b_M1_RelativeOut(t *testing.T) {
	const app = renderDir + "/myapp"
	run := func(e *renderHost) testkit.Result {
		e.r.WriteFile(app+"/compose.yaml", []byte("services: {}\n"))
		return e.h.Render(t, e.r.Path(app), "--dir", "..", "--service", "myapp", "--out", "mintmark.env", "--init-ledger")
	}
	t.Run("app folder .gitignore", func(t *testing.T) {
		e := newRenderHost(t)
		e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
		e.r.WriteFile(app+"/.gitignore", []byte("mintmark.env\n*.mintmark-tmp-*\n"))
		if res := run(e); res.Code != 0 {
			t.Fatalf("exit %d, want 0\n%s", res.Code, res.Stderr)
		}
		if _, err := os.Stat(e.r.Path(app + "/mintmark.env")); err != nil {
			t.Errorf("mintmark.env not written in the app folder: %v", err)
		}
	})
	t.Run("anchored at the top", func(t *testing.T) {
		e := newRenderHost(t)
		e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
		e.r.WriteFile(".gitignore", []byte("/mintmark.env\n/.mintmark.env.mintmark-tmp-*\n"))
		res := run(e)
		if res.Code != 2 || !strings.Contains(string(res.Stderr), "not ignored by Git") {
			t.Fatalf("exit %d, want 2 (not ignored)\n%s", res.Code, res.Stderr)
		}
		if _, err := os.Stat(e.r.Path(app + "/mintmark.env")); err == nil {
			t.Error("mintmark.env was written where Git would commit it")
		}
	})
}

// TestRender_FinalReview_J1_ComposeUnsafe: a sealed file whose value Docker Compose would change
// (here a $) is refused by render as a backstop, writing nothing, naming the variable and why,
// never the value.
func TestRender_FinalReview_J1_ComposeUnsafe(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	p := renderDir + "/.env.sops"
	// EncryptAs takes any plaintext; the value still holds a canary for the leak checks.
	testkit.EncryptAs(t, e.r, p, "dotenv", []byte("SMTP_PASSWORD="+testkit.Canary("dollar")+"$word\n"))
	testkit.Seal(t, e.r, p, e.op.Signer(), testkit.SealFields{})
	res := e.render(t, "--init-ledger")
	out := string(res.Stderr)
	if res.Code != 1 || !strings.Contains(out, "SMTP_PASSWORD") || !strings.Contains(out, "has a $") || !strings.Contains(out, "mintmark edit") {
		t.Fatalf("exit %d, want 1 naming SMTP_PASSWORD and the $\n%s", res.Code, out)
	}
	if _, err := os.Stat(e.out); err == nil {
		t.Error("a .env was written")
	}
}
