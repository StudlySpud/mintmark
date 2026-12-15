package serve_test

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// fakeSSHKeygen puts an ssh-keygen first on the minter's PATH that records each call's
// arguments, one line per call, in the returned file, then runs the real one, unless its
// standard input holds fail, when it exits 1 without signing.
func (f *fixture) fakeSSHKeygen(fail string) string {
	f.t.Helper()
	real, err := exec.LookPath("ssh-keygen")
	if err != nil {
		f.t.Fatal(err)
	}
	dir := f.t.TempDir()
	calls := filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >> '` + calls + `'
in=$(mktemp)
cat > "$in"
if [ -n '` + fail + `' ] && grep -q '` + fail + `' "$in"; then rm -f "$in"; echo "fake ssh-keygen: refusing" >&2; exit 1; fi
'` + real + `' "$@" < "$in"; s=$?
rm -f "$in"
exit $s
`
	if err := os.WriteFile(filepath.Join(dir, "ssh-keygen"), []byte(script), 0o755); err != nil {
		f.t.Fatal(err)
	}
	f.env = append(f.env, "PATH="+dir+":"+os.Getenv("PATH"))
	return calls
}

func signCalls(t *testing.T, calls string) int {
	t.Helper()
	data, _ := os.ReadFile(calls)
	return strings.Count(string(data), "-Y sign")
}

// TestMint_F9_DryRunGeneratesNothing: US2 scenario 6. A dry run answers 200 with each file's
// name, rotation, path and receipt path, and no file or receipt; it signs nothing (no ssh-keygen
// -Y sign), its mint line is "validated" with no content hash, and nothing is written.
func TestMint_F9_DryRunGeneratesNothing(t *testing.T) {
	f := newFixture(t)
	calls := f.fakeSSHKeygen("")
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	before := signCalls(t, calls)
	r := m.Mint(tok, []byte(`{"host":"app-host-01","service":"myapp","dry_run":true,"secrets":[
 {"name":"MYAPP_A","type":"base64","bytes":32,"rotation":"allowed"},
 {"name":"MYAPP_B","type":"uuid","rotation":"forbidden","comment":"Kept."}]}`))
	var body map[string]any
	if err := json.Unmarshal(r.Body, &body); err != nil || r.Status != 200 {
		t.Fatalf("dry run: %d %s", r.Status, r.Body)
	}
	want := `{"dry_run":true,"files":[` +
		`{"name":"MYAPP_A","path":"hosts/app-host-01/secrets/myapp/MYAPP_A.env.sops","receipt_path":"hosts/app-host-01/secrets/myapp/MYAPP_A.env.sops.mint","rotation":"allowed"},` +
		`{"name":"MYAPP_B","path":"hosts/app-host-01/secrets/myapp/MYAPP_B.env.sops","receipt_path":"hosts/app-host-01/secrets/myapp/MYAPP_B.env.sops.mint","rotation":"forbidden"}]}`
	delete(body, "request_id")
	if got, _ := json.Marshal(body); string(got) != want {
		t.Errorf("dry run body:\n%s\nwant\n%s", got, want)
	}
	if n := signCalls(t, calls) - before; n != 0 {
		t.Errorf("the dry run ran ssh-keygen -Y sign %d times", n)
	}
	m.WaitEvents("mint", 1)
	lines := logLines(t, m, "mint")
	if len(lines) != 1 || lines[0]["outcome"] != "validated" || lines[0]["dry_run"] != true || strings.Contains(string(m.Output()), "content_sha256") {
		t.Errorf("mint line: %v", lines)
	}
	noMintedFiles(t, f.data)
	// A real mint after it signs once per secret: the fake really is on the minter's PATH.
	mintOK(t, m, tok, secretWith(okSecret))
	if n := signCalls(t, calls) - before; n != 1 {
		t.Errorf("a one-secret mint ran ssh-keygen -Y sign %d times, want 1", n)
	}
}

// TestServe_N9_Headers: US2 scenario 7. Every kind of response the minter gives, each checked by
// testkit.CheckResponseHeaders (which Minter.Do applies to every response of every test): no-store,
// no Server header, JSON as application/json; charset=utf-8 with one trailing newline, and
// WWW-Authenticate on 401 and Allow on 405.
func TestServe_N9_Headers(t *testing.T) {
	f := newFixture(t)
	f.addHost("app-host-02")
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	seen := map[int]bool{}
	do := func(method, path, token, ct string, body string) {
		r := m.Do(method, path, token, ct, []byte(body))
		if err := testkit.CheckResponseHeaders(r.Status, r.Header, r.Body); err != nil {
			t.Errorf("%s %s: %d: %v", method, path, r.Status, err)
		}
		seen[r.Status] = true
	}
	do("GET", "/v1/signing-key", "", "", "")
	do("POST", "/v1/mint", tok, "application/json", secretWith(okSecret))
	do("POST", "/v1/mint", tok, "application/json", `{"host":"app-host-01","service":"myapp","dry_run":true,"secrets":[{`+okSecret+`}]}`)
	do("POST", "/v1/mint", tok, "application/json", `{"x":1}`)
	do("POST", "/v1/mint", "", "application/json", secretWith(okSecret))
	do("POST", "/v1/mint", tok, "application/json", `{"host":"app-host-02","service":"myapp","secrets":[{`+okSecret+`}]}`)
	do("GET", "/nothing", "", "", "")
	do("GET", "/v1/mint", "", "", "")
	do("POST", "/v1/mint", tok, "application/json", `{"host":"`+strings.Repeat("a", 17000)+`"}`)
	do("POST", "/v1/mint", tok, "text/plain", secretWith(okSecret))
	m.Stop()

	g := newFixture(t)
	tok2 := g.storeToken("agent-cloud", nil)
	os.Remove(filepath.Join(g.data, "operator_signers"))
	n := g.start()
	r := n.Mint(tok2, []byte(secretWith(okSecret)))
	if err := testkit.CheckResponseHeaders(r.Status, r.Header, r.Body); err != nil {
		t.Errorf("503: %v", err)
	}
	seen[r.Status] = true

	// Milestone 5's answers: a trusted proxy's malformed header (400), and each limit's 429.
	h := newFixture(t)
	h.config += "trusted_proxies:\n  - 127.0.0.0/8\nlimits:\n  per_token_per_minute: 1\n  auth_failures_per_ip_per_minute: 1\n"
	tok3 := h.storeToken("agent-cloud", nil)
	p := h.start()
	seen429 := false
	send := func(token, xff string) {
		req, err := http.NewRequest("POST", p.URL+"/v1/mint", strings.NewReader(`{"host":"app-host-01","service":"myapp","dry_run":true,"secrets":[{`+okSecret+`}]}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Forwarded-For", xff)
		r := p.Send(req)
		if err := testkit.CheckResponseHeaders(r.Status, r.Header, r.Body); err != nil {
			t.Errorf("%s from %s: %d: %v", token[:8], xff, r.Status, err)
		}
		seen[r.Status] = true
		seen429 = seen429 || r.Status == 429
	}
	send(tok3, "unknown")       // 400 invalid_request
	send(tok3, "203.0.113.1")   // 200
	send(tok3, "203.0.113.1")   // 429 per token
	send(aToken, "203.0.113.2") // 401
	send(aToken, "203.0.113.2") // 429 address gate
	p.Stop()
	if !seen429 {
		t.Error("no 429 was checked")
	}
	for _, s := range []int{200, 201, 400, 401, 403, 404, 405, 413, 415, 429, 503} {
		if !seen[s] {
			t.Errorf("no %d response was checked", s)
		}
	}
}
