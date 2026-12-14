package testkit

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
func startKit(t *testing.T) *kit {
	t.Helper()
	RequireAgeKeygen(t)
	dir := filepath.Join(t.TempDir(), "kit")
	if out, ok := runKit(t, t.TempDir(), dir); !ok {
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
	resp, err := client.Do(req)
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
	if st, err := k.minterSh("status"); err != nil || !strings.Contains(st, "ready") {
		t.Errorf("minter.sh status: %v %s", err, st)
	}
	if out, err := k.minterSh("stop"); err != nil || !strings.Contains(out, "stopped") {
		t.Errorf("minter.sh stop: %v %s", err, out)
	}
	if out, err := k.minterSh("status"); err == nil || !strings.Contains(out, "not running") {
		t.Errorf("status after stop: %v %s", err, out)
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
