package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
// (here $$) is refused by render as a backstop, writing nothing, naming the variable and why,
// never the value.
func TestRender_FinalReview_J1_ComposeUnsafe(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	p := renderDir + "/.env.sops"
	// EncryptAs takes any plaintext; the value still holds a canary for the leak checks.
	testkit.EncryptAs(t, e.r, p, "dotenv", []byte("SMTP_PASSWORD="+testkit.Canary("dollar")+"$$word\n"))
	testkit.Seal(t, e.r, p, e.op.Signer(), testkit.SealFields{})
	res := e.render(t, "--init-ledger")
	out := string(res.Stderr)
	if res.Code != 1 || !strings.Contains(out, "SMTP_PASSWORD") || !strings.Contains(out, "has $$") || !strings.Contains(out, "mintmark edit") {
		t.Fatalf("exit %d, want 1 naming SMTP_PASSWORD and the $$\n%s", res.Code, out)
	}
	if _, err := os.Stat(e.out); err == nil {
		t.Error("a .env was written")
	}
}

// TestRender_DollarQuoted: a value with a $, such as a password hash, is written in single quotes,
// which Docker Compose reads back unchanged; the other values are written as they are.
func TestRender_DollarQuoted(t *testing.T) {
	e := newRenderHost(t)
	p := renderDir + "/.env.sops"
	hash, plain := "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$"+testkit.Canary("hash"), testkit.Canary("plain")
	testkit.EncryptAs(t, e.r, p, "dotenv", []byte("APP_HASH="+hash+"\nAPP_KEY="+plain+"\n"))
	testkit.Seal(t, e.r, p, e.op.Signer(), testkit.SealFields{})
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("exit %d, want 0\n%s", res.Code, res.Stderr)
	}
	b, err := os.ReadFile(e.out)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "APP_HASH='"+hash+"'\nAPP_KEY="+plain+"\n" {
		t.Error("the .env does not hold the hash in single quotes and the other value as it is")
	}
}

// before records the .env and the ledger; the function it returns fails the test if either changed.
func (e *renderHost) before(t *testing.T) func(what string) {
	t.Helper()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			return "missing"
		}
		return string(b)
	}
	env, led := read(e.out), read(e.h.Ledger)
	return func(what string) {
		t.Helper()
		if read(e.out) != env {
			t.Errorf("%s: the .env changed", what)
		}
		if read(e.h.Ledger) != led {
			t.Errorf("%s: the ledger changed", what)
		}
	}
}

// fillLedger adds absent entries to the host's ledger until it is exactly the largest one Mintmark
// reads.
func (e *renderHost) fillLedger(t *testing.T) {
	t.Helper()
	l, err := ledger.Load(e.h.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	add := func(n, pathLen int) {
		path := fmt.Sprintf("old/%05d", n)
		l.Entries = append(l.Entries, ledger.Entry{Kind: ledger.KindSealed, Path: path + strings.Repeat("a", pathLen-len(path)),
			ContentSHA256: strings.Repeat("a", 64), SignedAt: at, NewestSignedAt: at, ChangedAt: at, Status: ledger.StatusAbsent, How: ledger.HowDeployed})
	}
	before := len(l.Marshal())
	add(0, 1000)
	entry := len(l.Marshal()) - before - 1000 // an entry's size but for its path
	left := ledger.MaxSize - before - entry - 1000
	for n := 1; left > 0; n++ {
		size := entry + 3500
		if left < 2*size {
			size = left / 2
			add(n, size-entry)
			add(n+1, left-size-entry)
			break
		}
		add(n, size-entry)
		left -= size
	}
	if err := ledger.Write(e.h.Ledger, l); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(e.h.Ledger); err != nil || fi.Size() != ledger.MaxSize {
		t.Fatalf("the ledger is not full: %v %v", fi, err)
	}
}

// TestRender_FR001_AnyPath: a sealed file deploys again and again whatever it is called, and never
// stops another service's deploy.
func TestRender_FR001_AnyPath(t *testing.T) {
	for _, name := range []string{"mail v2", "mail(v2)", "mail,v2", "mail~v2", "café"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newRenderHost(t)
			e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
			e.sealed(t, renderDir+"/"+name+".env.sops", "SMTP_PASSWORD")
			for i, args := range [][]string{{"--init-ledger"}, {}, {"--service", "myapp"}} {
				res := e.render(t, args...)
				if res.Code != 0 {
					t.Fatalf("render %d: exit %d\n%s", i+1, res.Code, res.Stderr)
				}
				if i == 1 && strings.Count(string(res.Stdout), "unchanged") != 2 {
					t.Errorf("second render:\n%s", res.Stdout)
				}
			}
		})
	}
}

// TestRender_FR001_OldLedger: a ledger the last release wrote and could not read back works again,
// with every entry kept.
func TestRender_FR001_OldLedger(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	old := `{"version":1,"entries":[{"kind":"sealed","path":"hosts/app-host-01/mail v2 (old).env.sops","content_sha256":"` + strings.Repeat("a", 64) +
		`","signed_at":"2026-12-06T09:10:11Z","newest_signed_at":"2026-12-06T09:10:11Z","status":"absent","changed_at":"2026-12-15T10:00:00Z","how":"deployed"}],"accepted_by_hand":[]}`
	os.WriteFile(e.h.Ledger, []byte(old), 0o600)
	if res := e.render(t); res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	l, err := ledger.Load(e.h.Ledger)
	if err != nil || len(l.Entries) != 2 || l.Sealed("hosts/app-host-01/mail v2 (old).env.sops") == nil {
		t.Errorf("entries lost: %v", err)
	}
}

// TestRender_FR003_UnrecordablePath: a file whose path the ledger cannot hold is refused by name,
// before anything is decrypted.
func TestRender_FR003_UnrecordablePath(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	e.sealed(t, renderDir+"/mail\nv2.env.sops", "SMTP_PASSWORD")
	unchanged := e.before(t)
	e.h.AgeKeyFile, _ = testkit.NewAgeKey(t, true) // sops would fail: the refusal comes first
	res := e.render(t)
	if out := string(res.Stderr); res.Code != 2 || !strings.Contains(out, `mail\nv2.env.sops"`) || !strings.Contains(out, "U+000A") {
		t.Errorf("exit %d\n%s", res.Code, res.Stderr)
	}
	unchanged("refused")
}

// TestRender_FR004_FullLedger: a deploy whose ledger would be too large to read back is refused,
// with the .env and ledger as they were.
func TestRender_FR004_FullLedger(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	e.fillLedger(t)
	if res := e.render(t); res.Code != 0 {
		t.Fatalf("nothing new: exit %d\n%s", res.Code, res.Stderr)
	}
	e.mint(t, "myapp", "MYAPP_NEW_KEY", "allowed")
	unchanged := e.before(t)
	if res := e.render(t); res.Code != 2 || !strings.Contains(string(res.Stderr), "larger than 8 MiB") {
		t.Errorf("exit %d\n%s", res.Code, res.Stderr)
	}
	unchanged("full")
}

// renderJSON is what the tests read of render --json.
type renderJSON struct {
	Result      string   `json:"result"`
	Notes       []string `json:"notes"`
	LedgerSaved *bool    `json:"ledger_saved"`
	Failure     *struct{ Check, Hint string }
}

// renderJSON renders with --json.
func (e *renderHost) renderJSON(t *testing.T, args ...string) (testkit.Result, renderJSON) {
	t.Helper()
	res := e.render(t, append(args, "--json")...)
	var j renderJSON
	if err := json.Unmarshal(res.Stdout, &j); err != nil {
		t.Fatalf("%v\n%s%s", err, res.Stdout, res.Stderr)
	}
	return res, j
}

// TestRender_FR007_NothingInScope: a render that finds nothing for a service or folder this host
// has never deployed is refused, and what the app runs with stays.
func TestRender_FR007_NothingInScope(t *testing.T) {
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	e.mint(t, "alpha", "ALPHA_KEY", "allowed")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	yaml := renderDir + "-yaml/config.sops.yaml"
	e.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/`, Age: []string{e.h.Recipient}})
	testkit.SignFile(t, e.r, ".sops.yaml", e.op.Signer(), testkit.NSSops)
	testkit.EncryptAs(t, e.r, yaml, "yaml", []byte("password: "+testkit.Canary("yaml")+"\n"))
	testkit.Seal(t, e.r, yaml, e.op.Signer(), testkit.SealFields{})
	os.MkdirAll(e.r.Path("hosts/empty"), 0o755)
	unchanged := e.before(t)
	for name, c := range map[string]struct {
		args []string
		want []string
	}{
		"misspelled service": {[]string{"--dir", renderDir, "--service", "myap"},
			[]string{"the service myap", "Services with minted files here: alpha, myapp.", "If the service has no secrets, remove render from its deploy"}},
		"empty folder":     {[]string{"--dir", "hosts/empty"}, []string{"hosts/empty", "no dotenv secret file", "check --dir"}},
		"only a YAML file": {[]string{"--dir", renderDir + "-yaml"}, []string{"no dotenv secret file"}},
		"service in an empty folder": {[]string{"--dir", "hosts/empty", "--service", "myapp"},
			[]string{"the service myapp", "No service has minted files here."}},
	} {
		t.Run(name, func(t *testing.T) {
			res := e.h.Render(t, e.r.Dir, append(c.args, "--out", e.out)...)
			out := string(res.Stderr)
			if res.Code != 2 || !strings.Contains(out, "nothing was written: the previous .env and ledger are unchanged") {
				t.Errorf("exit %d\n%s", res.Code, out)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("does not say %q:\n%s", w, out)
				}
			}
			unchanged(name)
		})
	}
	if res, j := e.renderJSON(t, "--service", "myap"); res.Code != 2 || j.Failure == nil || j.Failure.Check != "scope" {
		t.Errorf("--json: exit %d\n%s", res.Code, res.Stdout)
	}
	e.h.Ledger = filepath.Join(t.TempDir(), "new", "ledger.json")
	if res := e.render(t, "--init-ledger", "--service", "myap"); res.Code != 2 {
		t.Errorf("--init-ledger: exit %d\n%s", res.Code, res.Stderr)
	}
	if _, err := os.Stat(e.h.Ledger); err == nil {
		t.Error("--init-ledger: a ledger was created")
	}
}

// TestRender_FR009_LastSecretGone: once a service was deployed here, removing its last secret still
// deploys, again and again, whether its entry is absent or retired.
func TestRender_FR009_LastSecretGone(t *testing.T) {
	for _, retired := range []bool{false, true} {
		t.Run(fmt.Sprintf("retired %v", retired), func(t *testing.T) {
			e := newRenderHost(t)
			p := e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
			e.mint(t, "other", "OTHER_KEY", "allowed")
			if res := e.render(t, "--init-ledger", "--service", "myapp"); res.Code != 0 {
				t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
			}
			hash, want := e.deleteMinted(t, p), ledger.StatusAbsent
			if retired {
				testkit.ApproveDeletion(t, e.r, e.op.Signer(), testkit.DeletionFields{MintedFor: "app-host-01", Name: "MYAPP_JWT_SECRET", DeletedSHA256: hash})
				want = ledger.StatusRetired
			}
			for i := range 2 {
				if res := e.render(t, "--service", "myapp"); res.Code != 0 {
					t.Fatalf("render %d: exit %d\n%s", i+1, res.Code, res.Stderr)
				}
				if b, err := os.ReadFile(e.out); err != nil || len(b) != 0 {
					t.Errorf("render %d: the .env has %d bytes, %v", i+1, len(b), err)
				}
				if got := e.entry(t, "MYAPP_JWT_SECRET").Status; got != want {
					t.Errorf("render %d: status %s, want %s", i+1, got, want)
				}
			}
		})
	}
}

// TestRender_FR010_HandWrittenOnly: a service whose secrets are all hand-written deploys with
// --include alone, with a note that says no minted file belongs to it.
func TestRender_FR010_HandWrittenOnly(t *testing.T) {
	for _, others := range []bool{true, false} {
		t.Run(fmt.Sprintf("other services %v", others), func(t *testing.T) {
			e := newRenderHost(t)
			want := "note: no minted file here belongs to the service mailer: only the included files were written. "
			if others {
				e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
				want += "Services with minted files here: myapp"
			} else {
				want += "No service has minted files here"
			}
			mail := renderDir + "/mail.env.sops"
			e.sealed(t, mail, "SMTP_PASSWORD")
			args := []string{"--init-ledger", "--service", "mailer", "--include", e.r.Path(mail)}
			res := e.render(t, args...)
			if res.Code != 0 || !strings.Contains(string(res.Stderr), want) {
				t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
			}
			if got := e.env(t); len(got) != 1 || got["SMTP_PASSWORD"] != e.vals["SMTP_PASSWORD"] {
				t.Errorf(".env holds %v", keys(got))
			}
			if _, j := e.renderJSON(t, args...); !slices.ContainsFunc(j.Notes, func(n string) bool { return strings.Contains(n, "the service mailer") }) {
				t.Errorf("--json notes: %q", j.Notes)
			}
		})
	}
	e := newRenderHost(t)
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	if res, j := e.renderJSON(t); res.Code != 0 || j.Notes == nil || len(j.Notes) != 0 || j.LedgerSaved == nil || !*j.LedgerSaved {
		t.Errorf("an ordinary render: exit %d\n%s", res.Code, res.Stdout)
	}
}

// TestRender_FR011_OutFails: when the .env cannot be written once the ledger is saved, render says
// what was saved and what to do, and doing it works. The .env's name leaves no room for the
// temporary file's, which stops root too.
func TestRender_FR011_OutFails(t *testing.T) {
	e := newRenderHost(t)
	keep := e.mint(t, "myapp", "MYAPP_KEEP", "allowed")
	gone := e.mint(t, "myapp", "MYAPP_GONE", "allowed")
	old := e.mint(t, "myapp", "MYAPP_OLD", "allowed")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	// An acceptance by hand of an older MYAPP_KEEP that is then not brought: the next render drops it.
	file, receipt := e.r.ReadFile(keep), e.r.ReadFile(keep+".mint")
	e.mint(t, "myapp", "MYAPP_KEEP", "allowed")
	if res := e.render(t); res.Code != 0 {
		t.Fatalf("exit %d\n%s", res.Code, res.Stderr)
	}
	newFile, newReceipt := e.r.ReadFile(keep), e.r.ReadFile(keep+".mint")
	e.r.WriteFile(keep, file)
	e.r.WriteFile(keep+".mint", receipt)
	if res := e.ledgerCmd(t, "accept", "--yes", "MYAPP_KEEP"); res.Code != 0 {
		t.Fatalf("accept: exit %d\n%s", res.Code, res.Stderr)
	}
	e.r.WriteFile(keep, newFile)
	e.r.WriteFile(keep+".mint", newReceipt)
	e.deleteMinted(t, gone)
	testkit.ApproveDeletion(t, e.r, e.op.Signer(), testkit.DeletionFields{MintedFor: "app-host-01", Name: "MYAPP_OLD", DeletedSHA256: e.deleteMinted(t, old)})

	good := e.out
	e.out = filepath.Join(filepath.Dir(good), strings.Repeat("o", 250))
	if err := os.WriteFile(e.out, []byte("PREVIOUS=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := e.render(t)
	out := string(res.Stdout) + string(res.Stderr)
	if res.Code != 2 || strings.Contains(out, "ledger are unchanged") {
		t.Errorf("exit %d\n%s", res.Code, out)
	}
	for _, w := range []string{"the ledger was saved and records this deploy, but " + e.out + " was not written: any previous one is unchanged",
		"render the same revision again", "MYAPP_GONE  gone from the repository", "MYAPP_OLD  retired", "dropped an unused hand acceptance for MYAPP_KEEP"} {
		if !strings.Contains(out, w) {
			t.Errorf("does not say %q:\n%s", w, out)
		}
	}
	if b, _ := os.ReadFile(e.out); string(b) != "PREVIOUS=1\n" {
		t.Error("the previous .env changed")
	}
	if res, j := e.renderJSON(t); res.Code != 2 || j.LedgerSaved == nil || !*j.LedgerSaved || j.Failure == nil || !strings.Contains(j.Failure.Hint, "the same revision again") {
		t.Errorf("--json: exit %d\n%s", res.Code, res.Stdout)
	}
	e.out = good
	if res := e.render(t); res.Code != 0 {
		t.Errorf("the same revision again: exit %d\n%s", res.Code, res.Stderr)
	}
	e.r.WriteFile(keep, append(newFile, "# changed\n"...))
	if res := e.render(t); res.Code == 0 || !strings.Contains(string(res.Stderr), "nothing was written: the previous .env and ledger are unchanged") {
		t.Errorf("a failure before the ledger is saved: exit %d\n%s", res.Code, res.Stderr)
	}
	if _, j := e.renderJSON(t); j.LedgerSaved == nil || *j.LedgerSaved {
		t.Error("--json: ledger_saved is not false")
	}
}

// TestRender_FR015_EditHint: the edit command render suggests for a file with a space in its name can
// be pasted.
func TestRender_FR015_EditHint(t *testing.T) {
	e := newRenderHost(t)
	p := renderDir + "/mail v2.env.sops"
	testkit.EncryptAs(t, e.r, p, "dotenv", []byte("SMTP_PASSWORD="+testkit.Canary("smtp")+"$$word\n"))
	testkit.Seal(t, e.r, p, e.op.Signer(), testkit.SealFields{})
	if res := e.render(t, "--init-ledger"); res.Code != 1 || !strings.Contains(string(res.Stderr), "mintmark edit '"+p+"' on") {
		t.Errorf("exit %d\n%s", res.Code, res.Stderr)
	}
}
