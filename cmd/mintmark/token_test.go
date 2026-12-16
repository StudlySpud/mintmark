package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// tokenEnv is a minter's inputs for the token commands: a repository with a signed policy for
// app-host-01, app-host-02 and lab-host, a data directory trusting its operator key, and a
// configuration naming the repository.
type tokenEnv struct {
	repo   *opRepo
	op     testkit.OperatorKey
	data   string
	config string
}

func newTokenEnv(t *testing.T) *tokenEnv {
	t.Helper()
	e := &tokenEnv{repo: newOpRepo(t), op: testkit.NewOperatorKey(t), data: t.TempDir()}
	testkit.SignFile(t, e.repo.Repo, ".mintmark/policy.yaml", e.op.Signer(), testkit.NSPolicy)
	testkit.SignFile(t, e.repo.Repo, ".sops.yaml", e.op.Signer(), testkit.NSSops)
	if err := os.WriteFile(filepath.Join(e.data, "operator_signers"), []byte(testkit.OperatorSigner(e.op.PublicKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.config = filepath.Join(t.TempDir(), "mintmark.yaml")
	cfg := "name: mint-01\nrepository: " + testkit.TestRepository + "\nlisten: \"127.0.0.1:1\"\n"
	if err := os.WriteFile(e.config, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

// create runs token create; on success the token goes to the leak checks.
func (e *tokenEnv) create(t *testing.T, args ...string) result {
	t.Helper()
	r := mm(t, append([]string{"token", "create", "--config", e.config, "--policy", e.repo.Path(".mintmark/policy.yaml"),
		"--sops-config", e.repo.Path(".sops.yaml"), "--data-dir", e.data}, args...)...)
	if r.code == 0 {
		tok := strings.TrimSpace(r.stdout)
		if !tokens.Grammar.MatchString(tok) {
			// The output may hold the token: describe its shape only.
			t.Fatalf("token create: stdout is not the token alone (%d bytes, %d lines, labelled %v)",
				len(r.stdout), strings.Count(r.stdout, "\n"), strings.Contains(r.stdout, "token: "))
		}
		testkit.RegisterValue(t, tok)
	}
	testkit.CheckNoLeak(t, []byte(r.stderr))
	return r
}

func (e *tokenEnv) store(t *testing.T) *tokens.Store {
	t.Helper()
	s, err := tokens.Read(e.data)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var idInOutput = regexp.MustCompile(`id: (tok_[A-Za-z0-9]{22})`)

func createdID(t *testing.T, r result) string {
	t.Helper()
	m := idInOutput.FindStringSubmatch(r.stderr)
	if m == nil {
		t.Fatalf("no id in:\n%s", r.stderr)
	}
	return m[1]
}

// TestTokenCreate_F19_NameHeldUntilRevoked: US3 scenario 1, F19 as revised (the operator,
// 2026-12-14). A name is held by one token that is not revoked; once that token is revoked the
// name can be issued again, under a new id.
func TestTokenCreate_F19_NameHeldUntilRevoked(t *testing.T) {
	e := newTokenEnv(t)
	r := e.create(t, "--name", "agent-cloud", "--hosts", "app-host-01,app-host-02")
	wantCode(t, r, 0, "create")
	wantOut(t, r, "create", "name: agent-cloud", "hosts: app-host-01, app-host-02", "This token is shown once. Store it now.")
	tok := strings.TrimSpace(r.stdout)
	first := createdID(t, r)
	s := e.store(t)
	if len(s.Tokens) != 1 || s.Tokens[0].ID != first || s.Tokens[0].SHA256 != tokens.Hash(tok) {
		t.Fatalf("store: %+v", s.Tokens)
	}
	r = e.create(t, "--name", "agent-cloud", "--hosts", "app-host-01")
	wantCode(t, r, 1, "name held")
	wantOut(t, r, "name held", "held by "+first, "token rotate agent-cloud", "Nothing was created")
	if n := len(e.store(t).Tokens); n != 1 {
		t.Fatalf("%d tokens, want 1: a refused create wrote one", n)
	}
	wantCode(t, mm(t, "token", "revoke", "--data-dir", e.data, first), 0, "revoke")
	r = e.create(t, "--name", "agent-cloud", "--hosts", "app-host-01")
	wantCode(t, r, 0, "name of a revoked token")
	if second := createdID(t, r); second == first {
		t.Fatal("the new token reused the old id")
	}
	for _, bad := range []string{"", "Agent", "-agent", "agent_cloud", strings.Repeat("a", 64)} {
		wantCode(t, e.create(t, "--name", bad, "--hosts", "app-host-01"), 2, "name "+bad)
	}
}

// rotate runs token rotate; on success the new token goes to the leak checks.
func (e *tokenEnv) rotate(t *testing.T, args ...string) result {
	t.Helper()
	r := mm(t, append([]string{"token", "rotate", "--config", e.config, "--policy", e.repo.Path(".mintmark/policy.yaml"),
		"--sops-config", e.repo.Path(".sops.yaml"), "--data-dir", e.data}, args...)...)
	if r.code == 0 {
		tok := strings.TrimSpace(r.stdout)
		if !tokens.Grammar.MatchString(tok) {
			t.Fatalf("token rotate: stdout is not the token alone (%d bytes)", len(r.stdout))
		}
		testkit.RegisterValue(t, tok)
	}
	testkit.CheckNoLeak(t, []byte(r.stderr))
	return r
}

// TestTokenRotate_F25: rotate replaces a token in one step: a new token with the same name and
// hosts, a new id, and the old one revoked. It refuses a name no token holds, and hosts the
// policy no longer names.
func TestTokenRotate_F25(t *testing.T) {
	e := newTokenEnv(t)
	r := e.create(t, "--name", "agent-cloud", "--hosts", "app-host-01,lab-host", "--no-expiry")
	wantCode(t, r, 0, "create")
	oldID, oldTok := createdID(t, r), strings.TrimSpace(r.stdout)
	r = e.rotate(t, "--expires", "30d", "agent-cloud")
	wantCode(t, r, 0, "rotate")
	wantOut(t, r, "rotate", "name: agent-cloud", "hosts: app-host-01, lab-host", "replaces: "+oldID+", now revoked")
	newID, newTok := createdID(t, r), strings.TrimSpace(r.stdout)
	if newID == oldID || newTok == oldTok {
		t.Fatal("rotate kept the old id or token")
	}
	s := e.store(t)
	old, cur := s.ByID(oldID), s.ByID(newID)
	if old.Revoked == nil || cur.Revoked != nil || s.Current("agent-cloud").ID != newID {
		t.Fatalf("after rotate: old %+v, new %+v", old, cur)
	}
	if cur.Expires == nil || cur.Expires.Sub(cur.Created) != 30*24*time.Hour || cur.SHA256 != tokens.Hash(newTok) {
		t.Fatalf("new token: %+v", cur)
	}
	before := mustReadFile(t, filepath.Join(e.data, tokens.StoreFile))
	r = e.rotate(t, "agent-other")
	wantCode(t, r, 1, "no such name")
	wantOut(t, r, "no such name", "token create", "Nothing was changed")
	wantCode(t, e.rotate(t, "Agent"), 2, "bad name")
	wantCode(t, e.rotate(t), 2, "no name")
	wantCode(t, e.rotate(t, "--expires", "1h", "--no-expiry", "agent-cloud"), 2, "both expiries")
	if string(mustReadFile(t, filepath.Join(e.data, tokens.StoreFile))) != string(before) {
		t.Fatal("a refused rotate changed the store")
	}
	// A host dropped from the policy: rotate refuses rather than narrow the token silently.
	e.repo.WritePolicy(strings.Replace(e.repo.policy(), "  lab-host:\n    recipients:\n      - "+e.repo.lab+"\n      - "+e.repo.op+"\n", "", 1))
	testkit.SignFile(t, e.repo.Repo, ".mintmark/policy.yaml", e.op.Signer(), testkit.NSPolicy)
	r = e.rotate(t, "agent-cloud")
	wantCode(t, r, 1, "host gone")
	wantOut(t, r, "host gone", "host lab-host of "+newID+" is no longer in the signed policy")
	if string(mustReadFile(t, filepath.Join(e.data, tokens.StoreFile))) != string(before) {
		t.Fatal("a refused rotate changed the store")
	}
}

// TestTokenCreate_F22_UnknownHostRefused: US3 scenario 2. Every host must be in the validly
// signed policy; there is no override.
func TestTokenCreate_F22_UnknownHostRefused(t *testing.T) {
	e := newTokenEnv(t)
	r := e.create(t, "--name", "agent", "--hosts", "app-host-01,app-host-09")
	wantCode(t, r, 1, "unknown host")
	wantOut(t, r, "unknown host", "host app-host-09 is not in the signed policy; sign the policy change first")
	if _, err := os.Stat(filepath.Join(e.data, tokens.StoreFile)); err == nil {
		t.Error("a refused create wrote tokens.json")
	}
	for _, bad := range []string{"", "app-host-01,", "app-host-01,app-host-01", "App-Host", "app-host-01, app-host-02"} {
		wantCode(t, e.create(t, "--name", "agent", "--hosts", bad), 2, "hosts "+bad)
	}
	wantCode(t, e.create(t, "--name", "agent", "--hosts", "lab-host"), 0, "inline host")
}

// TestTokenCreate_F22_NoValidPolicyRefused: US3 scenario 3. With no validly signed policy, as
// the minter would load it, nothing is created, and the reason is given. The serial record is
// read, never written.
func TestTokenCreate_F22_NoValidPolicyRefused(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, e *tokenEnv)
		want  string
	}{
		{"unsigned policy", func(t *testing.T, e *tokenEnv) { os.Remove(e.repo.Path(".mintmark/policy.yaml.sig")) }, "has no signature"},
		{"no operator key", func(t *testing.T, e *tokenEnv) { os.Remove(filepath.Join(e.data, "operator_signers")) }, "no operator key is trusted"},
		{"another repository", func(t *testing.T, e *tokenEnv) {
			cfg := strings.Replace(string(mustReadFile(t, e.config)), testkit.TestRepository, "acme/other", 1)
			os.WriteFile(e.config, []byte(cfg), 0o600)
		}, "not acme/other"},
		{"serial lower than the minter's record", func(t *testing.T, e *tokenEnv) {
			os.WriteFile(filepath.Join(e.data, "policy-state.json"), []byte(`{"serial":99,"policy_sha256":"`+strings.Repeat("a", 64)+`"}`+"\n"), 0o600)
		}, "lower than 99"},
		{"the minter's key as operator key", func(t *testing.T, e *tokenEnv) {
			key, pub := testkit.NewSigningKey(t)
			os.WriteFile(e.config, append(mustReadFile(t, e.config), "signing_key_file: "+key+"\n"...), 0o600)
			os.WriteFile(filepath.Join(e.data, "operator_signers"), []byte(testkit.OperatorSigner(e.op.PublicKey)+"\n"+testkit.OperatorSigner(pub)+"\n"), 0o600)
		}, "invariant 7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newTokenEnv(t)
			c.setup(t, e)
			state, _ := os.ReadFile(filepath.Join(e.data, "policy-state.json"))
			r := e.create(t, "--name", "agent", "--hosts", "app-host-01")
			wantCode(t, r, 1, c.name)
			wantOut(t, r, c.name, "no validly signed policy", c.want, "Nothing was changed")
			if _, err := os.Stat(filepath.Join(e.data, tokens.StoreFile)); err == nil {
				t.Error("tokens.json written")
			}
			after, _ := os.ReadFile(filepath.Join(e.data, "policy-state.json"))
			if string(after) != string(state) {
				t.Error("token create changed the serial record")
			}
		})
	}
	t.Run("valid policy leaves no serial record", func(t *testing.T) {
		e := newTokenEnv(t)
		wantCode(t, e.create(t, "--name", "agent", "--hosts", "app-host-01"), 0, "create")
		if _, err := os.Stat(filepath.Join(e.data, "policy-state.json")); err == nil {
			t.Error("token create wrote a serial record: only the minter does")
		}
	})
}

// TestTokenCreate_F23_DefaultAndNoExpiry: US3 scenario 4. 365 days by default, --expires from 1h
// to 3650d, or --no-expiry; never both.
func TestTokenCreate_F23_DefaultAndNoExpiry(t *testing.T) {
	e := newTokenEnv(t)
	for i, c := range []struct {
		args []string
		want time.Duration // 0: never
	}{
		{nil, 365 * 24 * time.Hour},
		{[]string{"--expires", "2h"}, 2 * time.Hour},
		{[]string{"--expires", "1h"}, time.Hour},
		{[]string{"--expires", "3650d"}, 3650 * 24 * time.Hour},
		{[]string{"--no-expiry"}, 0},
	} {
		r := e.create(t, append([]string{"--name", "agent-" + string(rune('a'+i)), "--hosts", "app-host-01"}, c.args...)...)
		wantCode(t, r, 0, strings.Join(c.args, " "))
		tk := e.store(t).ByID(createdID(t, r))
		switch {
		case c.want == 0 && tk.Expires != nil:
			t.Errorf("--no-expiry stored expires %v", tk.Expires)
		case c.want == 0:
			wantOut(t, r, "no expiry", "expires: never")
		case tk.Expires == nil || tk.Expires.Sub(tk.Created) != c.want:
			t.Errorf("%v: expires %v after created %v, want %v later", c.args, tk.Expires, tk.Created, c.want)
		}
	}
	for _, bad := range [][]string{
		{"--expires", "2h", "--no-expiry"}, {"--expires", "0h"}, {"--expires", "30m"}, {"--expires", "3651d"},
		{"--expires", "1w"}, {"--expires", "01d"}, {"--expires", "-1d"}, {"--expires", ""},
	} {
		wantCode(t, e.create(t, append([]string{"--name", "agent-x", "--hosts", "app-host-01"}, bad...)...), 2, strings.Join(bad, " "))
	}
}

// TestTokenList_F26_NeverShowsTokenOrHash: US3 scenario 7. The list shows every token with its
// state, never a token or its hash.
func TestTokenList_F26_NeverShowsTokenOrHash(t *testing.T) {
	e := newTokenEnv(t)
	wantCode(t, mm(t, "token", "list", "--data-dir", e.data), 0, "empty list")
	a := e.create(t, "--name", "agent-a", "--hosts", "app-host-01")
	b := e.create(t, "--name", "agent-b", "--hosts", "app-host-01,lab-host", "--no-expiry")
	wantCode(t, mm(t, "token", "revoke", "--data-dir", e.data, createdID(t, a)), 0, "revoke")
	secrets := []string{strings.TrimSpace(a.stdout), strings.TrimSpace(b.stdout)}
	for _, tk := range e.store(t).Tokens {
		secrets = append(secrets, tk.SHA256)
	}
	text := mm(t, "token", "list", "--data-dir", e.data)
	js := mm(t, "token", "list", "--json", "--data-dir", e.data)
	for _, r := range []result{text, js} {
		wantCode(t, r, 0, "list")
		for _, s := range secrets {
			if strings.Contains(r.all(), s) {
				t.Fatal("token list shows a token or a hash (F26)")
			}
		}
	}
	wantOut(t, text, "list", "ID", "LAST USED", "STATUS", createdID(t, a), "revoked", createdID(t, b), "active", "app-host-01,lab-host")
	var list []map[string]any
	if err := json.Unmarshal([]byte(js.stdout), &list); err != nil || len(list) != 2 {
		t.Fatalf("list --json: %v\n%s", err, js.stdout)
	}
	if list[0]["status"] != "revoked" || list[1]["status"] != "active" || list[1]["expires"] != nil || list[0]["last_used"] != nil {
		t.Errorf("list --json: %v", list)
	}
	for _, k := range []string{"id", "name", "hosts", "created", "expires", "last_used", "status"} {
		if _, ok := list[0][k]; !ok {
			t.Errorf("list --json has no %s", k)
		}
	}
	if len(list[0]) != 7 {
		t.Errorf("list --json has fields beyond the contract: %v", list[0])
	}
}

// TestTokenRevoke_F24_All: the emergency stop revokes every active token, after a confirmation
// or --yes, and nothing without one.
func TestTokenRevoke_F24_All(t *testing.T) {
	e := newTokenEnv(t)
	r := mm(t, "token", "revoke", "--all", "--yes", "--data-dir", e.data)
	wantCode(t, r, 0, "none active")
	wantOut(t, r, "none active", "no active tokens")
	var ids []string
	for _, n := range []string{"agent-a", "agent-b", "agent-c"} {
		ids = append(ids, createdID(t, e.create(t, "--name", n, "--hosts", "app-host-01")))
	}
	wantCode(t, mm(t, "token", "revoke", "--data-dir", e.data, ids[0]), 0, "revoke one")
	r = mm(t, "token", "revoke", "--data-dir", e.data, ids[0])
	wantCode(t, r, 1, "revoke again")
	wantOut(t, r, "revoke again", "already revoked")
	wantCode(t, mm(t, "token", "revoke", "--data-dir", e.data, "tok_ZZZZZZZZZZZZZZZZZZZZZZ"), 1, "unknown id")
	r = mm(t, "token", "revoke", "--data-dir", e.data, "mmk_tok_AAAAAAAAAAAAAAAAAAAAAA_secret")
	wantCode(t, r, 2, "not an id")
	if strings.Contains(r.all(), "secret") {
		t.Error("a bad id was echoed")
	}
	wantCode(t, mm(t, "token", "revoke", "--data-dir", e.data, "--all", ids[1]), 2, "--all and an id")
	before := mustReadFile(t, filepath.Join(e.data, tokens.StoreFile))

	// No terminal and no --yes: nothing.
	r = mm(t, "token", "revoke", "--all", "--data-dir", e.data)
	wantCode(t, r, 2, "--all without a terminal")
	wantOut(t, r, "--all without a terminal", "give --yes")
	// On a terminal, "n" declines and "y" confirms.
	no := testkit.RunPTY(t, e.data, nil, "n\n", testkit.Binary(t), "token", "revoke", "--all", "--data-dir", e.data)
	if no.ExitCode != 1 || !strings.Contains(string(no.Transcript), "revoke all 2 tokens? [y/N]") {
		t.Fatalf("declined: exit %d\n%s", no.ExitCode, no.Transcript)
	}
	if string(mustReadFile(t, filepath.Join(e.data, tokens.StoreFile))) != string(before) {
		t.Fatal("tokens changed without a confirmation")
	}
	yes := testkit.RunPTY(t, e.data, nil, "y\n", testkit.Binary(t), "token", "revoke", "--all", "--data-dir", e.data)
	if yes.ExitCode != 0 || !strings.Contains(string(yes.Transcript), "revoked 2 tokens") {
		t.Fatalf("confirmed: exit %d\n%s", yes.ExitCode, yes.Transcript)
	}
	for _, tk := range e.store(t).Tokens {
		if tk.Revoked == nil {
			t.Errorf("%s not revoked", tk.ID)
		}
	}
}

// TestTokenCreate_OnTerminal: on a terminal the token is shown with its label and the warning.
func TestTokenCreate_OnTerminal(t *testing.T) {
	e := newTokenEnv(t)
	res := testkit.RunPTYNoLeakCheck(t, e.data, nil, "", testkit.Binary(t), "token", "create", "--name", "agent", "--hosts", "app-host-01",
		"--config", e.config, "--policy", e.repo.Path(".mintmark/policy.yaml"), "--sops-config", e.repo.Path(".sops.yaml"), "--data-dir", e.data)
	tok := regexp.MustCompile(`token: (mmk_tok_\S+)`).FindStringSubmatch(string(res.Transcript))
	if res.ExitCode != 0 || tok == nil || !strings.Contains(string(res.Transcript), "This token is shown once") {
		t.Fatalf("exit %d\n%s", res.ExitCode, res.Transcript)
	}
	testkit.RegisterValue(t, tok[1])
}

func mustReadFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestToken_WrongUserRefused: a writing token command run as another user than the data
// directory's owner refuses, before writing anything the minter could not read.
func TestToken_WrongUserRefused(t *testing.T) {
	dir := t.TempDir()
	if err := checkOwner(dir, os.Geteuid()); err != nil {
		t.Fatalf("the owner was refused: %v", err)
	}
	err := checkOwner(dir, os.Geteuid()+1)
	if err == nil || !strings.Contains(err.Error(), "docker exec without -u") {
		t.Fatalf("another user: %v, want a refusal naming the fix", err)
	}
}

// TestToken_WrongUserCommandsRefuse: create, revoke and revoke --all run as another user than
// the data directory's owner refuse and write nothing (Phase 5 re-review R1).
func TestToken_WrongUserCommandsRefuse(t *testing.T) {
	e := newTokenEnv(t)
	r := e.create(t, "--name", "agent", "--hosts", "app-host-01")
	wantCode(t, r, 0, "create as the owner")
	id := createdID(t, r)
	path := filepath.Join(e.data, tokens.StoreFile)
	before := mustReadFile(t, path)
	orig := geteuid
	t.Cleanup(func() { geteuid = orig })
	geteuid = func() int { return orig() + 1 }
	for _, c := range []struct {
		what string
		run  func() result
	}{
		{"create", func() result { return e.create(t, "--name", "agent-2", "--hosts", "app-host-01") }},
		{"revoke", func() result { return mm(t, "token", "revoke", "--data-dir", e.data, id) }},
		{"revoke --all", func() result { return mm(t, "token", "revoke", "--all", "--yes", "--data-dir", e.data) }},
	} {
		res := c.run()
		wantCode(t, res, 1, c.what)
		wantOut(t, res, c.what, "docker exec without -u")
	}
	if string(mustReadFile(t, path)) != string(before) {
		t.Fatal("a command run as another user changed tokens.json")
	}
}

// TestToken_WritableStoreRefused: a token file others can write is refused by the commands
// (Phase 5 review L2), and never rewritten.
func TestToken_WritableStoreRefused(t *testing.T) {
	e := newTokenEnv(t)
	r := e.create(t, "--name", "agent", "--hosts", "app-host-01")
	wantCode(t, r, 0, "create")
	path := filepath.Join(e.data, tokens.StoreFile)
	if err := os.Chmod(path, 0o620); err != nil {
		t.Fatal(err)
	}
	before := mustReadFile(t, path)
	for _, args := range [][]string{{"list"}, {"revoke", createdID(t, r)}} {
		res := mm(t, append([]string{"token", args[0], "--data-dir", e.data}, args[1:]...)...)
		wantCode(t, res, 1, args[0])
		wantOut(t, res, args[0], "writable by group or others", "chmod 600", "Recovering an unreadable token store")
	}
	wantCode(t, e.create(t, "--name", "agent-2", "--hosts", "app-host-01"), 1, "create")
	if string(mustReadFile(t, path)) != string(before) {
		t.Fatal("a writable store was rewritten")
	}
}

// auditEvents reads the data directory's audit.jsonl strictly.
func auditEvents(t *testing.T, data string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(data, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		var v map[string]any
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatalf("audit line is not JSON: %q", l)
		}
		out = append(out, v)
	}
	return out
}

// TestTokenCmd_US5_AC2_AuditEvents: create, rotate, revoke and revoke --all each append one
// event to audit.jsonl, source command, naming ids, names and hosts, never a token or a hash
// (N19, N20; milestone 5 FR-017).
func TestTokenCmd_US5_AC2_AuditEvents(t *testing.T) {
	e := newTokenEnv(t)
	a := createdID(t, e.create(t, "--name", "agent-a", "--hosts", "app-host-01"))
	r := e.rotate(t, "agent-a")
	wantCode(t, r, 0, "rotate")
	a2 := createdID(t, r)
	b := createdID(t, e.create(t, "--name", "agent-b", "--hosts", "app-host-02"))
	c := createdID(t, e.create(t, "--name", "agent-c", "--hosts", "app-host-01"))
	wantCode(t, mm(t, "token", "revoke", "--data-dir", e.data, b), 0, "revoke")
	wantCode(t, mm(t, "token", "revoke", "--all", "--yes", "--data-dir", e.data), 0, "revoke --all")

	ev := auditEvents(t, e.data)
	want := []struct{ event, id string }{{"token_created", a}, {"token_rotated", a2}, {"token_created", b},
		{"token_created", c}, {"token_revoked", b}, {"tokens_revoked_all", ""}}
	if len(ev) != len(want) {
		t.Fatalf("%d events, want %d: %v", len(ev), len(want), ev)
	}
	for i, w := range want {
		if ev[i]["event"] != w.event || ev[i]["source"] != "command" || (w.id != "" && ev[i]["token_id"] != w.id) {
			t.Errorf("event %d: %v, want %s for %s", i, ev[i], w.event, w.id)
		}
	}
	if ev[0]["token_name"] != "agent-a" || asJSON(ev[0]["hosts"]) != `["app-host-01"]` || ev[0]["expires"] == nil {
		t.Errorf("token_created fields: %v", ev[0])
	}
	if ev[1]["replaced_token_id"] != a {
		t.Errorf("token_rotated does not name the token it replaced: %v", ev[1])
	}
	if ev[5]["count"] != float64(2) || asJSON(ev[5]["token_ids"]) != asJSON([]string{a2, c}) {
		t.Errorf("tokens_revoked_all: %v", ev[5])
	}
	raw := mustReadFile(t, filepath.Join(e.data, "audit.jsonl"))
	testkit.CheckNoLeak(t, raw)
	for _, tk := range e.store(t).Tokens {
		if strings.Contains(string(raw), tk.SHA256) {
			t.Fatal("a token hash is in audit.jsonl")
		}
	}
	if fi, _ := os.Stat(filepath.Join(e.data, "audit.jsonl")); fi.Mode().Perm() != 0o600 {
		t.Errorf("audit.jsonl mode %04o", fi.Mode().Perm())
	}
}

func asJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestToken_FinalReview_R7_PolicyAtRepo: without --policy, token create and rotate find the
// policy where the reference deployment mounts the repository (/repo/.mintmark/policy.yaml),
// not only at serve's own default.
func TestToken_FinalReview_R7_PolicyAtRepo(t *testing.T) {
	e := newTokenEnv(t)
	saved := policyCandidates
	t.Cleanup(func() { policyCandidates = saved })
	policyCandidates = []string{filepath.Join(t.TempDir(), "absent", "policy.yaml"), e.repo.Path(".mintmark/policy.yaml")}
	base := []string{"--config", e.config, "--sops-config", e.repo.Path(".sops.yaml"), "--data-dir", e.data}
	r := mm(t, append(append([]string{"token", "create"}, base...), "--name", "agent", "--hosts", "app-host-01")...)
	wantCode(t, r, exitOK, "token create without --policy")
	testkit.RegisterValue(t, strings.TrimSpace(r.stdout))
	r = mm(t, append(append([]string{"token", "rotate"}, base...), "agent")...)
	wantCode(t, r, exitOK, "token rotate without --policy")
	testkit.RegisterValue(t, strings.TrimSpace(r.stdout))
}
