package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/client"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// mintEnv is a running minter for app-host-01, app-host-02 and lab-host, a token for
// app-host-02, and the repository it serves as the checkout the client writes into, with the
// minter's key in .mintmark/allowed_signers.
type mintEnv struct {
	*tokenEnv
	minter *testkit.Minter
	token  string
}

func newMintEnv(t *testing.T) *mintEnv {
	t.Helper()
	e := &mintEnv{tokenEnv: newTokenEnv(t)}
	r := e.create(t, "--name", "agent", "--hosts", "app-host-02")
	wantCode(t, r, 0, "token create")
	e.token = strings.TrimSpace(r.stdout)
	e.minter = testkit.StartServe(t, testkit.ServeOptions{
		Config: "name: mint-01\nrepository: " + testkit.TestRepository + "\nlisten: \"{{listen}}\"\n",
		Policy: e.repo.Path(".mintmark/policy.yaml"), SopsConfig: e.repo.Path(".sops.yaml"), DataDir: e.data})
	res := e.minter.Do("GET", "/v1/signing-key", "", "", nil)
	var key struct {
		AllowedSigners string `json:"allowed_signers"`
	}
	if err := json.Unmarshal(res.Body, &key); err != nil || key.AllowedSigners == "" {
		t.Fatalf("signing key: %d %s", res.Status, res.Body)
	}
	e.repo.WriteFile(".mintmark/allowed_signers", []byte(key.AllowedSigners+"\n"))
	t.Setenv(mintTokenEnv, e.token)
	t.Setenv(mintURLEnv, e.minter.URL)
	for _, v := range []string{"MINTMARK_ALLOW_HTTP", "MINTMARK_CA_FILE", "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		t.Setenv(v, "")
	}
	return e
}

// mint runs mintmark mint in-process on the checkout, checking its output for leaks.
func (e *mintEnv) mint(t *testing.T, args ...string) result {
	t.Helper()
	res := mm(t, append([]string{"mint", "--repo", e.repo.Dir}, args...)...)
	testkit.CheckNoLeak(t, []byte(res.stdout), []byte(res.stderr))
	if strings.Contains(res.all(), e.token) {
		t.Fatal("the output holds the token")
	}
	return res
}

var twoSecrets = []string{"--host", "app-host-02", "--service", "myapp",
	"--secret", "MYAPP_DATA_KEY:hex:32", "--secret", "MYAPP_JWT_SECRET:base64",
	"--rotation", "MYAPP_DATA_KEY=forbidden", "--rotation", "MYAPP_JWT_SECRET=allowed",
	"--comment", "MYAPP_JWT_SECRET=signs session tokens"}

const svc2 = "hosts/app-host-02/secrets/myapp/"

// TestMint_US1_AC1_AC3: a two-secret mint writes four files and creates the host's secrets
// index, and verify passes; without --replace a second mint is refused before anything is sent;
// with --replace for one secret the summary says replaced and verify still passes.
func TestMint_US1_AC1_AC3(t *testing.T) {
	e := newMintEnv(t)
	res := e.mint(t, twoSecrets...)
	wantCode(t, res, exitOK, "mint")
	wantOut(t, res, "mint", "minted 2 secrets for app-host-02/myapp", svc2+"MYAPP_DATA_KEY.env.sops  rotation: forbidden",
		"index updated: hosts/app-host-02/secrets/mintmark.index", "receipt signatures: checked", "next: run mintmark verify")
	for _, p := range []string{"MYAPP_DATA_KEY.env.sops", "MYAPP_DATA_KEY.env.sops.mint", "MYAPP_JWT_SECRET.env.sops", "MYAPP_JWT_SECRET.env.sops.mint"} {
		if _, err := os.Stat(e.repo.Path(svc2 + p)); err != nil {
			t.Errorf("%s not written", p)
		}
	}
	if !strings.Contains(string(e.repo.ReadFile(svc2+"MYAPP_JWT_SECRET.env.sops.mint")), "comment: signs session tokens\n") {
		t.Error("the comment is not in the receipt")
	}
	if v := testkit.Verify(t, e.repo.Dir); v.Code != 0 {
		t.Fatalf("verify:\n%s", v.Stdout)
	}
	before := string(e.repo.ReadFile(svc2 + "MYAPP_JWT_SECRET.env.sops"))
	events := len(e.minter.LogLinesOf("mint"))

	again := e.mint(t, twoSecrets...)
	wantCode(t, again, exitCannotRun, "mint without --replace")
	wantOut(t, again, "refusal", "already exists", "--replace", "Nothing was sent")
	if n := len(e.minter.LogLinesOf("mint")); n != events {
		t.Errorf("a refused mint reached the minter (%d mint events, was %d)", n, events)
	}

	rep := e.mint(t, "--replace", "--host", "app-host-02", "--service", "myapp", "--secret", "MYAPP_JWT_SECRET:base64", "--rotation", "allowed")
	wantCode(t, rep, exitOK, "replace")
	wantOut(t, rep, "replace", "MYAPP_JWT_SECRET.env.sops  rotation: allowed  (replaced)")
	if string(e.repo.ReadFile(svc2+"MYAPP_JWT_SECRET.env.sops")) == before {
		t.Error("the replaced file is unchanged")
	}
	if v := testkit.Verify(t, e.repo.Dir); v.Code != 0 {
		t.Fatalf("verify after replace:\n%s", v.Stdout)
	}
}

// TestMint_US1_AC5_JSONAndDryRun: --dry-run writes nothing; --json is one document on success
// and on each kind of failure, with the contract's exit codes.
func TestMint_US1_AC5_JSONAndDryRun(t *testing.T) {
	e := newMintEnv(t)
	dry := e.mint(t, append([]string{"--dry-run"}, twoSecrets...)...)
	wantCode(t, dry, exitOK, "dry run")
	wantOut(t, dry, "dry run", "dry run: the minter would mint 2 secrets", "nothing was minted or written")
	if _, err := os.Stat(e.repo.Path(svc2)); err == nil {
		t.Error("a dry run wrote a folder")
	}

	type doc struct {
		Result string `json:"result"`
		Files  []struct {
			Path string `json:"path"`
		} `json:"files"`
		Index []string `json:"index"`
		Error *struct {
			Code, Detail, Hint string
		} `json:"error"`
	}
	parse := func(r result) doc {
		t.Helper()
		var d doc
		if strings.Count(strings.TrimSpace(r.stdout), "\n") != 0 || json.Unmarshal([]byte(r.stdout), &d) != nil {
			t.Fatalf("not one JSON document:\n%s", r.stdout)
		}
		return d
	}
	ok := e.mint(t, append([]string{"--json"}, twoSecrets...)...)
	wantCode(t, ok, exitOK, "json mint")
	if d := parse(ok); d.Result != "minted" || len(d.Files) != 2 || len(d.Index) != 1 || d.Error != nil {
		t.Errorf("json: %+v", d)
	}
	for _, c := range []struct {
		args   []string
		code   int
		result string
	}{
		{twoSecrets, exitCannotRun, "invalid"}, // exists
		{[]string{"--host", "app-host-02", "--service", "myapp", "--secret", "MYAPP_X:hex"}, exitCannotRun, "invalid"},
		{[]string{"--host", "app-host-01", "--service", "myapp", "--secret", "MYAPP_X:hex", "--rotation", "allowed"}, exitFailed, "refused"},
	} {
		r := e.mint(t, append([]string{"--json"}, c.args...)...)
		wantCode(t, r, c.code, strings.Join(c.args, " "))
		if d := parse(r); d.Result != c.result || d.Error == nil || d.Error.Hint == "" || r.stderr != "" {
			t.Errorf("%v: %+v, stderr %q", c.args, d, r.stderr)
		}
	}
	t.Setenv(mintURLEnv, "http://127.0.0.1:1")
	r := e.mint(t, append([]string{"--json"}, "--host", "app-host-02", "--service", "myapp", "--secret", "MYAPP_Y:uuid", "--rotation", "allowed")...)
	wantCode(t, r, exitUnreachable, "unreachable")
	if d := parse(r); d.Result != "unreachable" {
		t.Errorf("unreachable: %+v", d)
	}
}

// TestMint_US1_AC6_AC7_Transport: plain http:// to another machine is refused before anything is
// sent; a 401 with no token says no token was sent and where one comes from.
func TestMint_US1_AC6_AC7_Transport(t *testing.T) {
	e := newMintEnv(t)
	args := []string{"--host", "app-host-02", "--service", "myapp", "--secret", "MYAPP_X:hex", "--rotation", "allowed"}
	r := e.mint(t, append([]string{"--server", "http://mint.example.com"}, args...)...)
	wantCode(t, r, exitCannotRun, "plain http")
	wantOut(t, r, "plain http", "--allow-http")

	t.Setenv(mintTokenEnv, "")
	r = e.mint(t, args...)
	wantCode(t, r, exitFailed, "no token")
	wantOut(t, r, "no token", "401", "no token was sent: set MINTMARK_TOKEN or --token-file")
	if _, err := os.Stat(e.repo.Path(svc2)); err == nil {
		t.Error("a refused mint wrote something")
	}

	// A token file works; one holding anything else is refused without being shown.
	dir := t.TempDir()
	good := filepath.Join(dir, "token")
	if err := os.WriteFile(good, []byte(e.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.mint(t, append([]string{"--token-file", good}, args...)...), exitOK, "token file")
	bad := filepath.Join(dir, "bad")
	secret := testkit.Canary("tokenfile")
	if err := os.WriteFile(bad, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r = e.mint(t, append([]string{"--token-file", bad, "--replace"}, args...)...)
	wantCode(t, r, exitCannotRun, "bad token file")
	if strings.Contains(r.all(), secret) {
		t.Error("the token file's content was printed")
	}
}

// TestMint_US1_AC8_Lists: --list-hosts shows only the token's hosts, their path templates and the
// loaded trust files' hashes and signers (F82); --list-types shows every type.
func TestMint_US1_AC8_Lists(t *testing.T) {
	e := newMintEnv(t)
	h := e.mint(t, "--list-hosts")
	wantCode(t, h, exitOK, "list hosts")
	wantOut(t, h, "list hosts", "app-host-02  hosts/app-host-02/secrets/{service}/{name}.env.sops", "policy loaded: serial", ".sops.yaml loaded: sha256")
	if strings.Contains(h.stdout, "app-host-01") || strings.Contains(h.stdout, "lab-host") {
		t.Errorf("lists a host the token may not mint for:\n%s", h.stdout)
	}
	ty := e.mint(t, "--list-types")
	wantCode(t, ty, exitOK, "list types")
	for _, typ := range []string{"base64", "base64url", "hex", "alphanumeric", "uuid"} {
		wantOut(t, ty, "list types", typ)
	}
	j := e.mint(t, "--list-hosts", "--json")
	wantCode(t, j, exitOK, "list hosts json")
	if !strings.Contains(j.stdout, `"result":"hosts"`) {
		t.Errorf("json:\n%s", j.stdout)
	}
	wantCode(t, e.mint(t, "--list-hosts", "--list-types"), exitCannotRun, "both lists")
	// The built binary, as the test kit runs it.
	b := testkit.MintClient(t, e.repo.Dir, []string{mintURLEnv + "=" + e.minter.URL, mintTokenEnv + "=" + e.token}, "--list-types")
	if b.Code != 0 || !strings.Contains(string(b.Stdout), "alphanumeric") {
		t.Errorf("binary: exit %d\n%s%s", b.Code, b.Stdout, b.Stderr)
	}
}

// TestMint_US1_AC4_BadAnswerWritesNothing: a checkout whose .sops.yaml gives the host other
// recipients than the minter used (as when the minter has not loaded a re-key) fails the
// recipients check: exit 3, the check named, nothing written.
func TestMint_US1_AC4_BadAnswerWritesNothing(t *testing.T) {
	newMintEnv(t)
	other := testkit.NewRepo(t)
	_, r2 := testkit.NewAgeKey(t, true)
	other.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{r2}})
	res := mm(t, append([]string{"mint", "--repo", other.Dir}, twoSecrets...)...)
	testkit.CheckNoLeak(t, []byte(res.stdout), []byte(res.stderr))
	wantCode(t, res, exitBadResponse, "bad answer")
	wantOut(t, res, "bad answer", "failed the recipients check, so nothing was written", "hint:")
	if _, err := os.Stat(other.Path("hosts")); err == nil {
		t.Error("something was written")
	}
}

// TestMint_Review3_M2_L2_L3: files written but the index not (the host list cannot be read) is
// exit 5, written_incomplete, with the written files listed; a dry run marks what it would
// replace; a checkout whose own policy puts the file elsewhere fails the path check.
func TestMint_Review3_M2_L2_L3(t *testing.T) {
	e := newMintEnv(t)
	type doc struct {
		Result string `json:"result"`
		Files  []struct {
			Path     string `json:"path"`
			Replaced bool   `json:"replaced"`
		} `json:"files"`
		Error *struct {
			Code, Detail, Hint string
		} `json:"error"`
	}
	old := mintHosts
	mintHosts = func(*client.Caller) (*client.HostsResponse, error) { return nil, errors.New("injected") }
	r := e.mint(t, append([]string{"--json"}, twoSecrets...)...)
	mintHosts = old
	wantCode(t, r, exitIncomplete, "index failure")
	var d doc
	if err := json.Unmarshal([]byte(r.stdout), &d); err != nil {
		t.Fatalf("%v\n%s", err, r.stdout)
	}
	if d.Result != "written_incomplete" || d.Error == nil || d.Error.Code != "index" || len(d.Files) != 2 ||
		!strings.Contains(d.Error.Hint, "mintmark index") {
		t.Errorf("index failure: %s", r.stdout)
	}
	for _, f := range d.Files {
		if _, err := os.Stat(e.repo.Path(f.Path)); err != nil {
			t.Errorf("listed %s, not written", f.Path)
		}
	}

	dry := e.mint(t, "--dry-run", "--host", "app-host-02", "--service", "myapp",
		"--secret", "MYAPP_DATA_KEY:hex:32", "--secret", "MYAPP_NEW:uuid", "--rotation", "allowed")
	wantCode(t, dry, exitOK, "dry run")
	wantOut(t, dry, "dry run", svc2+"MYAPP_DATA_KEY.env.sops  rotation: allowed  (would replace)")
	if strings.Contains(dry.stdout, "MYAPP_NEW.env.sops  rotation: allowed  (would") {
		t.Errorf("a new secret marked as replaced:\n%s", dry.stdout)
	}

	other := testkit.NewRepo(t)
	other.WriteFile(".sops.yaml", e.repo.ReadFile(".sops.yaml"))
	other.WriteFile(".mintmark/policy.yaml", []byte(strings.Replace(string(e.repo.ReadFile(".mintmark/policy.yaml")),
		"hosts/{host}/secrets/{service}/{name}.env.sops", "hosts/{host}/{service}/{name}.env.sops", 1)))
	res := mm(t, "mint", "--repo", other.Dir, "--host", "app-host-02", "--service", "myapp", "--secret", "MYAPP_Z:uuid", "--rotation", "allowed")
	wantCode(t, res, exitBadResponse, "policy differs")
	wantOut(t, res, "policy differs", "failed the path check", "the minter's policy differs")
	if _, err := os.Stat(other.Path("hosts")); err == nil {
		t.Error("something was written")
	}
}

// TestMint_Issue41_IdentityExists: a secret moved to another folder still has its identity
// (minted for this host, this name): minting the name again for the host is refused before
// anything is sent, with --replace too, naming the file and the runbook, in text and JSON; a
// receipt that does not parse is left to verify (FR-029, contract ledger-and-mint.md).
func TestMint_Issue41_IdentityExists(t *testing.T) {
	e := newMintEnv(t)
	wantCode(t, e.mint(t, twoSecrets...), exitOK, "mint")
	moved := "hosts/app-host-02/secrets/other/MYAPP_DATA_KEY.env.sops"
	if err := os.MkdirAll(e.repo.Path("hosts/app-host-02/secrets/other"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", ".mint"} {
		if err := os.Rename(e.repo.Path(svc2+"MYAPP_DATA_KEY.env.sops"+s), e.repo.Path(moved+s)); err != nil {
			t.Fatal(err)
		}
	}
	events := len(e.minter.LogLinesOf("mint"))
	one := []string{"--host", "app-host-02", "--service", "myapp", "--secret", "MYAPP_DATA_KEY:hex:32", "--rotation", "forbidden"}

	for _, args := range [][]string{one, append([]string{"--replace"}, one...), append([]string{"--dry-run"}, one...)} {
		res := e.mint(t, args...)
		wantCode(t, res, exitCannotRun, strings.Join(args, " "))
		wantOut(t, res, "refusal", "mintmark mint: MYAPP_DATA_KEY already exists for app-host-02 in "+moved+" (moved there)",
			`hint: choose a new name and map it in compose: see docs/operator-guide.md, "Reusing a name a secret moved away from"`,
			"nothing was sent to the minter")
	}
	var d struct {
		Result string `json:"result"`
		Error  struct {
			Code string `json:"code"`
			Path string `json:"path"`
			Name string `json:"name"`
		} `json:"error"`
	}
	res := e.mint(t, append([]string{"--json"}, one...)...)
	if res.code != exitCannotRun || json.Unmarshal([]byte(res.stdout), &d) != nil || d.Result != "invalid" ||
		d.Error.Code != "identity_exists" || d.Error.Path != moved || d.Error.Name != "MYAPP_DATA_KEY" {
		t.Fatalf("--json: exit %d\n%s", res.code, res.all())
	}
	if n := len(e.minter.LogLinesOf("mint")); n != events {
		t.Errorf("a refused mint reached the minter (%d mint events, was %d)", n, events)
	}

	// A new name passes, whatever an unparseable receipt beside it says.
	e.repo.WriteFile(svc2+"junk.env.sops.mint", []byte("mintmark/v1\nname: MYAPP_DATA_KEY_2\nminted_for: app-host-02\n"))
	two := []string{"--host", "app-host-02", "--service", "myapp", "--secret", "MYAPP_DATA_KEY_2:hex:32", "--rotation", "forbidden"}
	wantCode(t, e.mint(t, two...), exitOK, "a new name")
}
