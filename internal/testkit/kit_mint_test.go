package testkit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// kit is a test kit made by setup.sh, with its minter started by minter.sh.
type kit struct {
	t                *testing.T
	dir, repo, token string
	env              []string // PATH with the built mintmark first
	opEnv            []string // the operator's: sops's age key and the operator SSH key
}

// startKit runs setup.sh in a new directory and starts the kit's minter with minter.sh; the
// minter is stopped at cleanup.
func startKit(t *testing.T, setupArgs ...string) *kit {
	t.Helper()
	RequireAgeKeygen(t)
	dir := filepath.Join(t.TempDir(), "kit")
	if out, ok := runKit(t, t.TempDir(), append(setupArgs, dir)...); !ok {
		t.Fatalf("setup.sh failed:\n%s", out)
	}
	k := &kit{t: t, dir: dir, repo: filepath.Join(dir, "repo"),
		env: []string{"PATH=" + filepath.Dir(Binary(t)) + string(os.PathListSeparator) + os.Getenv("PATH")}}
	k.opEnv = []string{"SOPS_AGE_KEY_FILE=" + filepath.Join(dir, "keys", "operator.age"),
		"MINTMARK_OPERATOR_KEY=" + filepath.Join(dir, "keys", "operator")}
	tok, err := os.ReadFile(filepath.Join(dir, "minter", "token"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "minter", "token")); fi.Mode().Perm() != 0o600 {
		t.Errorf("minter/token mode %v, want 0600", fi.Mode().Perm())
	}
	k.token = strings.TrimSpace(string(tok))
	RegisterValue(t, k.token)
	t.Cleanup(func() { k.minterSh("stop") })
	if out, err := k.minterSh("start"); err != nil || !strings.Contains(out, "and ready") {
		logs, _ := k.minterSh("logs")
		t.Fatalf("minter.sh start: %v\n%s\n%s", err, out, logs)
	}
	return k
}

func (k *kit) minterSh(arg string) (string, error) {
	cmd := exec.Command(filepath.Join(k.dir, "minter.sh"), arg)
	cmd.Env = toolEnv(k.env)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// mint posts request to the kit's minter with its token, as the quickstart's curl does, and
// writes each file and receipt where the response says.
func (k *kit) mint(request string) {
	k.t.Helper()
	req, _ := http.NewRequest("POST", "http://127.0.0.1:8787/v1/mint", strings.NewReader(request))
	req.Header.Set("Authorization", "Bearer "+k.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := newClient(k.t, "").Do(req)
	if err != nil {
		k.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	CheckNoLeak(k.t, body, nil)
	if resp.StatusCode != 201 {
		k.t.Fatalf("mint: %d %s", resp.StatusCode, body)
	}
	var out struct {
		Files []struct {
			Path        string `json:"path"`
			File        string `json:"file"`
			ReceiptPath string `json:"receipt_path"`
			Receipt     string `json:"receipt"`
		} `json:"files"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		k.t.Fatal(err)
	}
	for _, f := range out.Files {
		for p, data := range map[string]string{f.Path: f.File, f.ReceiptPath: f.Receipt} {
			full := filepath.Join(k.repo, filepath.FromSlash(p))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				k.t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
				k.t.Fatal(err)
			}
		}
	}
}

func (k *kit) git(args ...string) string {
	k.t.Helper()
	return string(run(k.t, k.repo, nil, nil, "git", args...))
}

// commit commits everything on the current branch.
func (k *kit) commit(msg string) {
	k.t.Helper()
	k.git("add", "-A")
	k.git("commit", "-q", "-m", msg)
}

// verifyBase runs verify --base main as CI would, and fails the test unless it exits want.
func (k *kit) verifyBase(want int) Result {
	k.t.Helper()
	res := Verify(k.t, k.repo, "--base", "main", "--repository", "local/infra")
	if res.Code != want {
		k.t.Fatalf("verify --base main: exit %d, want %d\n%s%s", res.Code, want, res.Stdout, res.Stderr)
	}
	return res
}

const kitMyapp = `{"host":"app-host-01","service":"myapp","secrets":[
 {"name":"MYAPP_JWT_SECRET","type":"base64","bytes":32,"rotation":"allowed","comment":"Signs login sessions."},
 {"name":"MYAPP_DATA_KEY","type":"base64","bytes":32,"rotation":"forbidden","comment":"Encrypts stored files."}]}`

// TestKit_US6_1_MintAndVerify: US6 scenarios 1 and 2. The kit's minter, started with minter.sh,
// mints with the kit's token over HTTP; the files, committed on a branch, pass verify --base
// main, and the host's key decrypts them.
func TestKit_US6_1_MintAndVerify(t *testing.T) {
	k := startKit(t)
	// A second minter.sh start, unaware of the first (as another kit's would be), refuses
	// rather than report success against the minter already on the port.
	pidfile := filepath.Join(k.dir, "minter", "serve.pid")
	pid, _ := os.ReadFile(pidfile)
	os.Remove(pidfile)
	if out, err := k.minterSh("start"); err == nil || !strings.Contains(out, "already listening") {
		t.Errorf("minter.sh start with the port taken: %v\n%s", err, out)
	}
	if err := os.WriteFile(pidfile, pid, 0o644); err != nil {
		t.Fatal(err)
	}
	k.git("checkout", "-q", "-b", "mint-myapp")
	k.mint(kitMyapp)
	k.commit("Mint myapp's secrets")
	res := k.verifyBase(0)
	if !strings.Contains(string(res.Stdout), "MYAPP_DATA_KEY") {
		t.Errorf("the summary does not list the new secrets:\n%s", res.Stdout)
	}
	out := run(t, k.repo, []string{"SOPS_AGE_KEY_FILE=" + filepath.Join(k.dir, "keys", "app-host-01.age")}, nil,
		"sops", "--disable-version-check", "decrypt", "--input-type", "dotenv", "--output-type", "dotenv",
		"hosts/app-host-01/secrets/myapp/MYAPP_JWT_SECRET.env.sops")
	if !bytes.HasPrefix(out, []byte("MYAPP_JWT_SECRET=")) {
		t.Error("app-host-01's key does not decrypt the minted file")
	}
	RegisterValue(t, strings.TrimSpace(strings.TrimPrefix(string(out), "MYAPP_JWT_SECRET=")))
	if st, err := k.minterSh("status"); err != nil || !strings.Contains(st, "and ready") {
		t.Errorf("minter.sh status: %v %s", err, st)
	}
	if out, err := k.minterSh("stop"); err != nil || !strings.Contains(out, "stopped") {
		t.Errorf("minter.sh stop: %v %s", err, out)
	}
	if out, err := k.minterSh("status"); err == nil || !strings.Contains(out, "not running") {
		t.Errorf("status after stop: %v %s", err, out)
	}

	// A stale pid file whose pid now belongs to another process (after a reboot, say): stop
	// leaves that process alone.
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer other.Process.Kill()
	if err := os.WriteFile(pidfile, []byte(strconv.Itoa(other.Process.Pid)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := k.minterSh("stop"); err != nil || !strings.Contains(out, "not running") {
		t.Errorf("minter.sh stop with a stale pid: %v %s", err, out)
	}
	if err := other.Process.Signal(syscall.Signal(0)); err != nil {
		t.Errorf("minter.sh stop signalled another process with the stale pid: %v", err)
	}
}

// TestKit_US6_3_MovingAService: US6 scenario 3, issue #19. The operator guide's "Moving a
// service", followed as written against minted files: move --dry-run, move, one commit; CI's
// verify --base lists the files as moved and passes, and the new host's key decrypts them.
func TestKit_US6_3_MovingAService(t *testing.T) {
	k := startKit(t)
	k.mint(kitMyapp)
	k.commit("Mint myapp's secrets")
	k.verifyBase(0) // on main: nothing changed

	k.git("checkout", "-q", "-b", "move-myapp")
	dry := RunEnv(t, k.repo, k.opEnv, "move", "--dry-run", "hosts/app-host-01/secrets/myapp", "--to", "app-host-02")
	if dry.Code != 0 || !strings.Contains(string(dry.Stdout), "MYAPP_DATA_KEY") || !strings.Contains(string(dry.Stdout), "rotation: forbidden") {
		t.Fatalf("move --dry-run: exit %d\n%s%s", dry.Code, dry.Stdout, dry.Stderr)
	}
	if k.git("status", "--porcelain") != "" {
		t.Fatal("move --dry-run changed the repository")
	}
	// As the guide writes it, at a terminal, answering its question.
	if res := RunPTY(t, k.repo, k.opEnv, "y\n", Binary(t), "move", "hosts/app-host-01/secrets/myapp", "--to", "app-host-02"); res.ExitCode != 0 {
		t.Fatalf("move: exit %d\n%s", res.ExitCode, res.Transcript)
	}
	k.commit("Move myapp to app-host-02")
	res := k.verifyBase(0)
	if strings.Count(strings.ToLower(string(res.Stdout)), "moved") < 2 {
		t.Errorf("verify --base does not list both files as moved:\n%s", res.Stdout)
	}
	out := run(t, k.repo, []string{"SOPS_AGE_KEY_FILE=" + filepath.Join(k.dir, "keys", "app-host-02.age")}, nil,
		"sops", "--disable-version-check", "decrypt", "--input-type", "dotenv", "--output-type", "dotenv",
		"hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops")
	if !bytes.HasPrefix(out, []byte("MYAPP_DATA_KEY=")) {
		t.Error("app-host-02's key does not decrypt the moved file")
	}
	RegisterValue(t, strings.TrimSpace(strings.TrimPrefix(string(out), "MYAPP_DATA_KEY=")))

	// After the move, the receipts still say minted_for app-host-01. Re-minting at the new host
	// makes receipts for app-host-02 at the same paths: a replacement of the moved secrets, never
	// a deletion and an unrelated addition. The rotatable one is listed as rotated; the forbidden
	// one fails CI until the operator approves it (F46, F47), as "Approving a forbidden rotation"
	// says. Found walking the quickstart.
	k.git("checkout", "-q", "main")
	k.git("merge", "-q", "--ff-only", "move-myapp")
	k.git("checkout", "-q", "-b", "remint-after-move")
	k.mint(`{"host":"app-host-02","service":"myapp","secrets":[{"name":"MYAPP_JWT_SECRET","type":"base64","bytes":32,"rotation":"allowed"}]}`)
	k.commit("Rotate the session key after the move")
	res = k.verifyBase(0)
	if !regexp.MustCompile(`(?m)^\s*rotated\s+app-host-02\s+MYAPP_JWT_SECRET`).Match(res.Stdout) || strings.Contains(string(res.Stdout), "deleted") {
		t.Errorf("a re-mint after a move is not listed as a rotation:\n%s", res.Stdout)
	}
	k.mint(`{"host":"app-host-02","service":"myapp","secrets":[{"name":"MYAPP_DATA_KEY","type":"base64","bytes":32,"rotation":"forbidden"}]}`)
	k.commit("Re-mint the data key after the move")
	res = k.verifyBase(1)
	if !strings.Contains(string(res.Stdout)+string(res.Stderr), "rotation: forbidden") || strings.Contains(string(res.Stdout), "DELETED") {
		t.Errorf("a forbidden secret replaced after a move passed as a deletion and an addition:\n%s%s", res.Stdout, res.Stderr)
	}
	p := "hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops"
	if acc := RunPTY(t, k.repo, k.opEnv, "y\n", Binary(t), "accept", "--reason", "re-encrypting the store", p); acc.ExitCode != 0 {
		t.Fatalf("accept after a move: exit %d\n%s", acc.ExitCode, acc.Transcript)
	}
	k.commit("Approve the data key's rotation")
	res = k.verifyBase(0)
	if !strings.Contains(string(res.Stdout), "re-encrypting the store") {
		t.Errorf("verify --base does not list the approved rotation after the move:\n%s", res.Stdout)
	}
}

// TestKit_US6_4_ApprovingAForbiddenRotation: US6 scenarios 4 and 5, issue #19. The operator
// guide's "Approving a forbidden rotation", followed as written: re-minting a rotation:
// forbidden secret fails CI; mintmark accept approves exactly that change and CI passes, listing
// it as an approved rotation; a further change needs a new approval.
func TestKit_US6_4_ApprovingAForbiddenRotation(t *testing.T) {
	k := startKit(t)
	k.mint(kitMyapp)
	k.commit("Mint myapp's secrets")

	k.git("checkout", "-q", "-b", "rotate-data-key")
	k.mint(`{"host":"app-host-01","service":"myapp","secrets":[{"name":"MYAPP_DATA_KEY","type":"base64","bytes":32,"rotation":"forbidden","comment":"Encrypts stored files."}]}`)
	k.commit("Re-mint the data key")
	res := k.verifyBase(1)
	if !strings.Contains(string(res.Stdout)+string(res.Stderr), "forbidden") {
		t.Errorf("the refusal does not say rotation is forbidden:\n%s%s", res.Stdout, res.Stderr)
	}
	p := "hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops"
	if acc := RunPTY(t, k.repo, k.opEnv, "y\n", Binary(t), "accept", "--reason", "re-encrypting the store", p); acc.ExitCode != 0 {
		t.Fatalf("accept: exit %d\n%s", acc.ExitCode, acc.Transcript)
	}
	k.commit("Approve the data key's rotation")
	res = k.verifyBase(0)
	if !strings.Contains(string(res.Stdout), "approved") || !strings.Contains(string(res.Stdout), "re-encrypting the store") {
		t.Errorf("verify --base does not list the approved rotation:\n%s", res.Stdout)
	}

	// The approval matches only that change: another re-mint needs a new one.
	k.mint(`{"host":"app-host-01","service":"myapp","secrets":[{"name":"MYAPP_DATA_KEY","type":"base64","bytes":32,"rotation":"forbidden"}]}`)
	k.commit("Re-mint again")
	k.verifyBase(1)
}

// guideSigningKeyExample is the valid-before line of the operator guide's "Replacing the
// minter's signing key", read from the guide itself so the example cannot drift from what
// verify accepts.
func guideSigningKeyExample(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	guide, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "docs", "operator-guide.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(guide), "\n## Replacing the minter's signing key\n")
	if !ok {
		t.Fatal("the operator guide has no \"Replacing the minter's signing key\"")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	m := regexp.MustCompile(`(?m)^\s*(mint-01 namespaces="mintmark/v1",valid-before="[0-9]{14}Z" ssh-ed25519 AAAA\.\.\.)$`).FindStringSubmatch(section)
	if m == nil {
		t.Fatalf("the runbook has no valid-before example of the form verify accepts (UTC, ending in Z):\n%s", section)
	}
	return m[1]
}

// TestKit_F34_ReplacingTheSigningKey: the operator guide's "Replacing the minter's signing
// key", walked against the kit's local minter (signing_key_file): move the key aside, make a
// new one with ssh-keygen and restart, pin the new line and give the old one the guide's valid-before
// line. Files the old key minted before the cutoff still verify, a new mint verifies, and a
// receipt the old key signs after the cutoff is refused. For a copied key the old line is
// removed, and the files it minted fail until they are re-minted.
func TestKit_F34_ReplacingTheSigningKey(t *testing.T) {
	UseHybridKeygen(t) // the new key is the guide's post-quantum type; the kit's old one is Ed25519
	example := guideSigningKeyExample(t)
	k := startKit(t)
	k.mint(kitMyapp)
	k.commit("Mint myapp's secrets with the old key")
	if res := Verify(t, k.repo); res.Code != 0 {
		t.Fatalf("verify before the rotation: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}

	// Step 1: move the key aside and start the minter, which generates a new one.
	key := filepath.Join(k.dir, "keys", "minter-signing")
	oldPub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // minted_at has whole seconds
	cutoff := time.Now().UTC().Truncate(time.Second)
	if _, err := k.minterSh("stop"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", ".pub"} {
		if err := os.Rename(key+s, key+".old"+s); err != nil {
			t.Fatal(err)
		}
	}
	// With signing_key_file the minter generates nothing: the guide's ssh-keygen line.
	run(t, k.dir, nil, nil, "ssh-keygen", "-q", "-t", "mldsa44-ed25519", "-N", "", "-C", "mint-01", "-f", key)
	if out, err := k.minterSh("start"); err != nil || !strings.Contains(out, "and ready") {
		logs, _ := k.minterSh("logs")
		t.Fatalf("minter.sh start with a new key: %v\n%s\n%s", err, out, logs)
	}
	show := RunEnv(t, k.repo, nil, "signing-key", "show", "--config", filepath.Join(k.dir, "minter", "mintmark.yaml"),
		"--data-dir", filepath.Join(k.dir, "minter", "data"))
	newLine, ok := strings.CutPrefix(regexp.MustCompile(`(?m)^allowed_signers: .*$`).FindString(string(show.Stdout)), "allowed_signers: ")
	if show.Code != 0 || !ok {
		t.Fatalf("signing-key show: exit %d\n%s%s", show.Code, show.Stdout, show.Stderr)
	}
	if strings.Contains(newLine, strings.Fields(string(oldPub))[1]) {
		t.Fatal("the minter kept its old key")
	}

	// Steps 2 and 3: pin the new line, and give the old one the guide's valid-before line.
	oldLine := strings.Replace(example, "ssh-ed25519 AAAA...", strings.TrimSpace(string(oldPub)), 1)
	oldLine = regexp.MustCompile(`valid-before="[0-9]{14}Z"`).ReplaceAllString(oldLine,
		`valid-before="`+cutoff.Format("20060102150405")+`Z"`)
	signers := filepath.Join(k.repo, ".mintmark", "allowed_signers")
	if err := os.WriteFile(signers, []byte(oldLine+"\n"+newLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	k.commit("Replace the minter's signing key")
	time.Sleep(1100 * time.Millisecond)
	k.mint(`{"host":"app-host-02","service":"other","secrets":[{"name":"OTHER_TOKEN","type":"hex","bytes":16,"rotation":"allowed"}]}`)
	k.commit("Mint with the new key")
	if res := Verify(t, k.repo); res.Code != 0 {
		t.Fatalf("verify after the rotation: exit %d, want 0 (old receipts before the cutoff and the new key's)\n%s%s", res.Code, res.Stdout, res.Stderr)
	}

	// The old key, used after the cutoff, is refused.
	if _, err := k.minterSh("stop"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", ".pub"} {
		if err := os.Rename(key+s, key+".new"+s); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(key+".old"+s, key+s); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := k.minterSh("start"); err != nil || !strings.Contains(out, "and ready") {
		t.Fatalf("minter.sh start with the old key: %v\n%s", err, out)
	}
	k.git("checkout", "-q", "-b", "old-key-after-cutoff")
	k.mint(`{"host":"app-host-02","service":"late","secrets":[{"name":"LATE_TOKEN","type":"hex","bytes":16,"rotation":"allowed"}]}`)
	k.commit("Mint with the old key after the cutoff")
	res := Verify(t, k.repo)
	if res.Code != 1 || !strings.Contains(string(res.Stdout)+string(res.Stderr), "LATE_TOKEN") {
		t.Fatalf("verify with a receipt the old key signed after the cutoff: exit %d, want 1 naming LATE_TOKEN\n%s%s", res.Code, res.Stdout, res.Stderr)
	}

	// May have been copied: the old line is removed, and everything it minted fails until
	// re-minted, which is why the runbook says so.
	k.git("checkout", "-q", "main")
	if err := os.WriteFile(signers, []byte(newLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	k.commit("Remove the copied key")
	res = Verify(t, k.repo)
	if res.Code != 1 || !strings.Contains(string(res.Stdout)+string(res.Stderr), "MYAPP_DATA_KEY") {
		t.Errorf("verify with the old line removed: exit %d, want 1 naming the old key's files\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
}

// TestKit_F46_ForbiddenReplacedElsewhere: product spec F46 and F47, against the kit's minter.
// Deleting a service on app-host-01 and minting it again for app-host-02 in one change replaces
// its forbidden secret, so CI refuses it until the operator approves; and a replacement minted
// with rotation: allowed is refused even then, by accept and by CI.
func TestKit_F46_ForbiddenReplacedElsewhere(t *testing.T) {
	k := startKit(t)
	k.mint(kitMyapp)
	k.commit("Mint myapp's secrets")

	k.git("checkout", "-q", "-b", "remint-elsewhere")
	k.git("rm", "-q", "-r", "hosts/app-host-01/secrets/myapp")
	k.mint(strings.Replace(kitMyapp, `"host":"app-host-01"`, `"host":"app-host-02"`, 1))
	k.commit("Move myapp by minting it again on app-host-02")
	res := k.verifyBase(1)
	if out := string(res.Stdout) + string(res.Stderr); !strings.Contains(out, "MYAPP_DATA_KEY for app-host-02 is rotation: forbidden") {
		t.Errorf("CI does not refuse the replaced forbidden secret:\n%s", out)
	}
	p := "hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops"
	acc := RunPTY(t, k.repo, k.opEnv, "y\n", Binary(t), "accept", "--reason", "moving the store", p)
	if acc.ExitCode != 0 || !strings.Contains(string(acc.Transcript), "replaces MYAPP_DATA_KEY for app-host-01") {
		t.Fatalf("accept: exit %d\n%s", acc.ExitCode, acc.Transcript)
	}
	k.commit("Approve")
	res = k.verifyBase(0)
	if !strings.Contains(string(res.Stdout), "moving the store") || strings.Contains(string(res.Stdout), "DELETED") {
		t.Errorf("verify --base does not list one approved rotation:\n%s", res.Stdout)
	}

	// Dropping the protection: the replacement says rotation: allowed.
	k.git("checkout", "-q", "main")
	k.git("checkout", "-q", "-b", "drop-protection")
	k.mint(`{"host":"app-host-01","service":"myapp","secrets":[{"name":"MYAPP_DATA_KEY","type":"base64","bytes":32,"rotation":"allowed"}]}`)
	k.commit("Re-mint the data key as allowed")
	q := "hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops"
	acc = RunPTY(t, k.repo, k.opEnv, "y\n", Binary(t), "accept", "--reason", "suspected leak", q)
	if acc.ExitCode != 1 || !strings.Contains(string(acc.Transcript), "stays forbidden") {
		t.Errorf("accept of a forbidden secret made allowed: exit %d, want 1\n%s", acc.ExitCode, acc.Transcript)
	}
	res = k.verifyBase(1)
	if !strings.Contains(string(res.Stdout)+string(res.Stderr), "stays forbidden") {
		t.Errorf("CI does not refuse a forbidden secret made allowed:\n%s%s", res.Stdout, res.Stderr)
	}
}

// TestKit_US1_TLSRenewal: a kit made with --tls serves HTTPS with a certificate from its own CA;
// minter.sh renew writes a new one and minter.sh reload has the running minter serve it, with no
// restart. renew in a kit without TLS says so and fails.
func TestKit_US1_TLSRenewal(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("openssl is not on PATH: the kit's --tls needs it (AGENTS.md, Building and testing)")
	}
	k := startKit(t, "--tls")
	ca := filepath.Join(k.dir, "minter", "tls", "ca.crt")
	client := newClient(t, ca)
	leaf := func() string {
		t.Helper()
		resp, err := client.Get("https://127.0.0.1:8787/readyz")
		if err != nil {
			t.Fatalf("GET /readyz over TLS: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("/readyz %d", resp.StatusCode)
		}
		sum := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
		return hex.EncodeToString(sum[:])
	}
	before := leaf()
	if fi, err := os.Stat(filepath.Join(k.dir, "minter", "tls", "server.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("server.key: %v", err)
	}
	if out, err := k.minterSh("renew"); err != nil || !strings.Contains(out, "renewed") {
		t.Fatalf("minter.sh renew: %v %s", err, out)
	}
	if out, err := k.minterSh("reload"); err != nil {
		t.Fatalf("minter.sh reload: %v %s", err, out)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		client.CloseIdleConnections()
		if leaf() != before {
			break
		}
		if time.Now().After(deadline) {
			logs, _ := k.minterSh("logs")
			t.Fatalf("still serving the old certificate after renew and reload:\n%s", logs)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st, err := k.minterSh("status"); err != nil || !strings.Contains(st, "https://127.0.0.1:8787 and ready") {
		t.Errorf("minter.sh status: %v %s", err, st)
	}
	if logs, _ := k.minterSh("logs"); !strings.Contains(logs, `"event":"tls_reloaded"`) || strings.Contains(logs, "PRIVATE KEY") {
		t.Errorf("the log has no tls_reloaded, or quotes a key:\n%s", logs)
	}

	plain := filepath.Join(t.TempDir(), "kit")
	if out, ok := runKit(t, t.TempDir(), plain); !ok {
		t.Fatalf("setup.sh failed:\n%s", out)
	}
	cmd := exec.Command(filepath.Join(plain, "minter.sh"), "renew")
	cmd.Env = toolEnv(k.env)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "does not serve TLS") {
		t.Errorf("renew without TLS: %v %s", err, out)
	}
}

// TestKit_US8_Loop: the kit's whole loop (loop.sh, setup.sh --loop) up to render: the host pins
// the minter's key, the agent mints with mintmark mint, verify passes, render writes the .env
// (mode 0600) with both names, and no value appears in the loop's output. Run again, it mints
// nothing new and renders again. compose up is CI's image job; here, without Docker, it says so.
func TestKit_US8_Loop(t *testing.T) {
	RequireAgeKeygen(t)
	parent, home := t.TempDir(), t.TempDir()
	dir := filepath.Join(parent, "kit")
	out, ok := runKit(t, home, "--loop", dir)
	if !ok {
		t.Fatalf("setup.sh --loop failed:\n%s", out)
	}
	CheckNoLeak(t, []byte(out))
	if tok, err := os.ReadFile(filepath.Join(dir, "minter", "token")); err != nil || bytes.Contains([]byte(out), bytes.TrimSpace(tok)) {
		t.Errorf("the kit's token appears in the loop's output (%v)", err)
	}
	loopOut := out[strings.Index(out, "== minter"):]
	for _, want := range []string{"== trust add: pin the minter's key on app-host-01", "== mint: two secrets",
		"== verify", "== render: app-host-01 deploys myapp", "deploy/myapp/.env (mode 600)", "== compose up"} {
		if !strings.Contains(loopOut, want) {
			t.Errorf("the loop did not say %q:\n%s", want, loopOut)
		}
	}
	if !strings.Contains(loopOut, "compose up skipped: docker") && !strings.Contains(loopOut, "Done: minted, verified, rendered and deployed.") {
		t.Errorf("the loop neither deployed nor said why not:\n%s", loopOut)
	}
	host := filepath.Join(dir, "hosts", "app-host-01")
	env := filepath.Join(host, "deploy", "myapp", ".env")
	fi, err := os.Stat(env)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf(".env: %v, mode %v", err, fi)
	}
	data, _ := os.ReadFile(env)
	var values [][]byte
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		name, value, _ := strings.Cut(line, "=")
		if name != "MYAPP_JWT_SECRET" && name != "MYAPP_DATA_KEY" || len(value) < 16 {
			t.Errorf(".env has an unexpected line for %q", name)
		}
		values = append(values, []byte(value))
	}
	if len(values) != 2 {
		t.Errorf(".env has %d lines, want 2", len(values))
	}
	for _, f := range []string{"ledger.json", "allowed_signers"} {
		if _, err := os.Stat(filepath.Join(host, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	ledger, _ := os.ReadFile(filepath.Join(host, "ledger.json"))
	for _, v := range values {
		if bytes.Contains([]byte(out), v) || bytes.Contains(ledger, v) {
			t.Errorf("a minted value appears in the loop's output or the ledger")
		}
	}

	cmd := exec.Command(filepath.Join(dir, "loop.sh"))
	cmd.Env = toolEnv([]string{"HOME=" + home, "PATH=" + filepath.Dir(Binary(t)) + string(os.PathListSeparator) + os.Getenv("PATH")})
	again, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(again), "already minted: nothing to do") || !strings.Contains(string(again), "(mode 600)") {
		t.Errorf("loop.sh again: %v\n%s", err, again)
	}
	for _, v := range values {
		if bytes.Contains(again, v) {
			t.Errorf("a minted value appears in the second run's output")
		}
	}
}
