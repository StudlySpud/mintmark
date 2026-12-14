package serve_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// errorBody is a 5.4 error body.
type errorBody struct {
	Error     string `json:"error"`
	Detail    string `json:"detail"`
	RequestID string `json:"request_id"`
}

func decodeError(t *testing.T, r testkit.Response) errorBody {
	t.Helper()
	var e errorBody
	dec := json.NewDecoder(strings.NewReader(string(r.Body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || e.Error == "" || e.Detail == "" || e.RequestID == "" {
		t.Fatalf("%d %s: not a 5.4 error body with error, detail and request_id", r.Status, r.Body)
	}
	return e
}

// secretWith is a one-secret request for app-host-01 whose secret has the given fields.
func secretWith(fields string) string {
	return `{"host":"app-host-01","service":"myapp","secrets":[{` + fields + `}]}`
}

const okSecret = `"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"`

// TestMint_5_2_EachRuleRefused: US2 scenario 3. Every rule of 5.2, broken once against a running
// minter: 400 invalid_request naming the JSON path and the rule, never the submitted value (each
// carries a canary), nothing minted, and the request's mint line refused with no content hash.
// internal/mint's TestParseRequest_Refused covers every variant of each rule; this proves each
// rule reaches the wire as the contract says.
func TestMint_5_2_EachRuleRefused(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	c := strings.ToLower(testkit.Canary("refused")) // a submitted value no response may repeat
	C := strings.ToUpper(strings.ReplaceAll(c, "-", "_"))
	cases := []struct{ name, body, detail string }{
		{"invalid UTF-8", "{\"host\":\"\xff" + c + "\"}", "body: is not valid UTF-8"},
		{"not JSON", `host=` + c, "body: is not valid JSON"},
		{"not an object", `["` + c + `"]`, "body: must be one JSON object"},
		{"trailing data", `{"host":"app-host-01"}` + c, "body: has data after the JSON object"},
		{"unknown field", `{"host":"app-host-01","` + c + `":1}`, "body: unknown field"},
		{"unknown secret field", secretWith(okSecret + `,"value":"` + c + `"`), "secrets[0]: unknown field"},
		{"duplicate key", `{"host":"app-host-01","host":"` + c + `"}`, "host: duplicate key"},
		{"wrong type", `{"host":["` + c + `"]}`, "host: must be a string"},
		{"lone surrogate", secretWith(okSecret + `,"comment":"\ud800` + c + `"`), "body: has a \\u escape of a lone surrogate"},
		{"host missing", `{"service":"myapp","secrets":[{` + okSecret + `}]}`, "host: is required"},
		{"host pattern", `{"host":"App-` + C + `","service":"myapp","secrets":[{` + okSecret + `}]}`, "host: must match ^[a-z0-9][a-z0-9.-]{0,62}$"},
		{"service pattern", `{"host":"app-host-01","service":"../` + c + `","secrets":[{` + okSecret + `}]}`, "service: must match ^[a-z0-9][a-z0-9-]{0,62}$"},
		{"no secrets", `{"host":"app-host-01","service":"myapp","secrets":[]}`, "secrets: must have 1 to 32 entries"},
		{"33 secrets", `{"host":"app-host-01","service":"myapp","secrets":[` + strings.Repeat(`{},`, 32) + `{}]}`, "secrets: must have 1 to 32 entries"},
		{"name pattern", secretWith(`"name":"myapp_` + c + `","type":"hex","bytes":16,"rotation":"allowed"`), "secrets[0].name: must match ^[A-Z][A-Z0-9_]{0,63}$"},
		{"name SOPS_", `{"host":"app-host-01","service":"sops","secrets":[{"name":"SOPS_X","type":"hex","bytes":16,"rotation":"allowed"}]}`, "secrets[0].name: must not start with SOPS_"},
		// The default suffix is lower case, so the name pattern refuses it first; internal/mint's
		// TestParseRequest_Refused reaches the suffix rule itself with an upper-case suffix.
		{"name lower-case suffix", secretWith(`"name":"MYAPP_X_unencrypted","type":"hex","bytes":16,"rotation":"allowed"`), "secrets[0].name: must match ^[A-Z][A-Z0-9_]{0,63}$"},
		{"name prefix", secretWith(`"name":"OTHER_` + C + `","type":"hex","bytes":16,"rotation":"allowed"`), "secrets[0].name: must start with MYAPP_"},
		{"name duplicate", `{"host":"app-host-01","service":"myapp","secrets":[{` + okSecret + `},{` + okSecret + `}]}`, "secrets[1].name: duplicate name"},
		{"type unknown", secretWith(`"name":"MYAPP_X","type":"` + c + `","bytes":16,"rotation":"allowed"`), "secrets[0].type: must be one of"},
		{"bytes missing", secretWith(`"name":"MYAPP_X","type":"hex","rotation":"allowed"`), "secrets[0].bytes: is required for type hex"},
		{"length not allowed", secretWith(okSecret + `,"length":16`), "secrets[0].length: is not allowed for type hex"},
		{"bytes out of bounds", secretWith(`"name":"MYAPP_X","type":"hex","bytes":129,"rotation":"allowed"`), "secrets[0].bytes: must be 16 to 128"},
		{"rotation missing", secretWith(`"name":"MYAPP_X","type":"uuid"`), "secrets[0].rotation: is required"},
		{"rotation other", secretWith(`"name":"MYAPP_X","type":"uuid","rotation":"` + c + `"`), "secrets[0].rotation: must be allowed or forbidden"},
		{"comment control", secretWith(okSecret + `,"comment":"` + c + `\u0007"`), "secrets[0].comment: must be 1 to 200"},
		{"comment too long", secretWith(okSecret + `,"comment":"` + c + strings.Repeat("x", 200) + `"`), "secrets[0].comment: must be 1 to 200"},
		{"dry_run not boolean", `{"host":"app-host-01","dry_run":"` + c + `"}`, "dry_run: must be true or false"},
	}
	for _, tc := range cases {
		r := m.Mint(tok, []byte(tc.body))
		e := decodeError(t, r)
		if r.Status != 400 || e.Error != "invalid_request" || !strings.HasPrefix(e.Detail, tc.detail) {
			t.Errorf("%s: %d %s, want 400 invalid_request starting %q", tc.name, r.Status, r.Body, tc.detail)
		}
		for _, v := range []string{c, C, "App-", "../", "OTHER_", "myapp_"} {
			if strings.Contains(string(r.Body), v) {
				t.Errorf("%s: the response repeats the submitted %q: %s", tc.name, v, r.Body)
			}
		}
	}
	m.WaitEvents("mint", len(cases))
	for _, l := range logLines(t, m, "mint") {
		if l["outcome"] != "refused" || l["error"] != "invalid_request" || l["secrets"] != nil {
			t.Errorf("mint line: %v", l)
		}
	}
	m.Stop()
	for _, v := range []string{c, C} {
		if strings.Contains(string(m.Output()), v) {
			t.Errorf("the log repeats a submitted value %q", v)
		}
	}
	noMintedFiles(t, f.data)
}

// noMintedFiles: the data directory never holds a minted file or receipt (the minter writes none).
func noMintedFiles(t *testing.T, dir string) {
	t.Helper()
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && (strings.HasSuffix(p, ".env.sops") || strings.HasSuffix(p, ".mint")) {
			t.Errorf("a minted file in the data directory: %s", p)
		}
		return nil
	})
}

// TestMint_F27_UnknownHostSameAsUnpermitted: US2 scenario 2. A host in no policy, a policy host
// the token may not use, and the same with a dry run: one identical 403 apart from request_id.
func TestMint_F27_UnknownHostSameAsUnpermitted(t *testing.T) {
	f := newFixture(t)
	f.addHost("app-host-02")
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	var want string
	for _, body := range []string{
		`{"host":"app-host-09","service":"myapp","secrets":[{` + okSecret + `}]}`,
		`{"host":"app-host-02","service":"myapp","secrets":[{` + okSecret + `}]}`,
		`{"host":"app-host-09","service":"myapp","dry_run":true,"secrets":[{` + okSecret + `}]}`,
		`{"host":"app-host-02","service":"myapp","dry_run":true,"secrets":[{` + okSecret + `}]}`,
	} {
		r := m.Mint(tok, []byte(body))
		e := decodeError(t, r)
		e.RequestID = ""
		got, _ := json.Marshal(e)
		if r.Status != 403 || e.Error != "host_not_permitted" {
			t.Errorf("%s: %d %s", body, r.Status, r.Body)
		}
		if want == "" {
			want = string(got)
		} else if string(got) != want {
			t.Errorf("%s: %s differs from %s (F27)", body, got, want)
		}
	}
}

// TestMint_5_4_TooLarge: US2 scenario 4. A body over 16,384 bytes is 413, whether its length is
// declared or streamed; exactly 16,384 bytes is read and judged on its content.
func TestMint_5_4_TooLarge(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	pad := func(n int) []byte {
		base := secretWith(okSecret + `,"comment":"x"`)
		return []byte(base + strings.Repeat(" ", n-len(base)))
	}
	if r := m.Mint(tok, pad(16385)); r.Status != 413 || decodeError(t, r).Error != "too_large" {
		t.Errorf("16,385 bytes: %d %s", r.Status, r.Body)
	}
	if r := m.Mint(tok, pad(16384)); r.Status != 201 {
		t.Errorf("16,384 bytes: %d %s", r.Status, r.Body)
	}
	// Streamed, with no Content-Length.
	req, _ := http.NewRequest("POST", m.URL+"/v1/mint", strings.NewReader(string(pad(40000))))
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	if r := m.Send(req); r.Status != 413 || decodeError(t, r).Error != "too_large" {
		t.Errorf("streamed 40,000 bytes: %d %s", r.Status, r.Body)
	}
}

// TestMint_5_4_UnsupportedMediaType: US2 scenario 4. Only application/json, with at most
// charset=utf-8, as one Content-Type header.
func TestMint_5_4_UnsupportedMediaType(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	body := []byte(secretWith(okSecret))
	for _, ct := range []string{"", "text/plain", "text/json", "application/jsonx", "application/json+x",
		"application/json; charset=latin-1", "application/json; charset=utf-8; x=y", "multipart/form-data"} {
		if r := m.Do("POST", "/v1/mint", tok, ct, body); r.Status != 415 || decodeError(t, r).Error != "unsupported_media_type" {
			t.Errorf("Content-Type %q: %d %s", ct, r.Status, r.Body)
		}
	}
	req, _ := http.NewRequest("POST", m.URL+"/v1/mint", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Content-Type", "application/json")
	if r := m.Send(req); r.Status != 415 || decodeError(t, r).Error != "unsupported_media_type" {
		t.Errorf("two Content-Type headers: %d %s", r.Status, r.Body)
	}
}

// TestMint_5_4_NotReadyAfterAuth: US2 scenario 5. On a minter that is not ready, a request
// without a valid token still gets the one 401, so a stranger learns nothing of its state, and
// one with a valid token gets 503 not_ready.
func TestMint_5_4_NotReadyAfterAuth(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent-cloud", nil)
	revoked := f.storeToken("agent-revoked", func(t *tokens.Token) { r := t.Created.Add(time.Minute); t.Revoked = &r })
	wrongSecret := tok[:len(tok)-1] + map[bool]string{true: "B", false: "A"}[strings.HasSuffix(tok, "A")]
	testkit.RegisterValue(t, wrongSecret)
	os.Remove(filepath.Join(f.data, "operator_signers"))
	m := f.start()
	// Every 401 comes before 503: a stranger learns nothing of the minter's state.
	for name, bad := range map[string]string{"no token": "", "wrong secret": wrongSecret, "revoked": revoked} {
		if r := m.Mint(bad, []byte(secretWith(okSecret))); r.Status != 401 || decodeError(t, r).Error != "unauthorized" {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	r := m.Mint(tok, []byte(secretWith(okSecret)))
	if e := decodeError(t, r); r.Status != 503 || e.Error != "not_ready" || e.Detail != "the minter is not ready; see its log" {
		t.Errorf("valid token: %d %s", r.Status, r.Body)
	}
}

// TestServe_5_1_UnroutedAndMethods: only this milestone's routes answer; anything else is 404
// with no body, a routed path with another method 405 naming Allow, both with no body.
func TestServe_5_1_UnroutedAndMethods(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	for _, c := range []struct {
		method, path string
		status       int
		allow        string
	}{
		{"GET", "/", 404, ""},
		{"POST", "/v1/mint/", 404, ""},
		{"POST", "/v1/Mint", 404, ""},
		{"GET", "/v1/health", 404, ""},
		{"POST", "/v1/mint/../mint", 404, ""},
		{"GET", "/v1/mint", 405, "POST"},
		{"PUT", "/v1/mint", 405, "POST"},
		{"POST", "/v1/signing-key", 405, "GET"},
		{"DELETE", "/v1/signing-key", 405, "GET"},
	} {
		r := m.Do(c.method, c.path, "", "", nil)
		if r.Status != c.status || len(r.Body) != 0 || r.Header.Get("Allow") != c.allow {
			t.Errorf("%s %s: %d Allow %q body %q, want %d Allow %q and no body", c.method, c.path, r.Status, r.Header.Get("Allow"), r.Body, c.status, c.allow)
		}
	}
}

// TestMint_F29_NonAgeRecipientRule: edge case. A signed .sops.yaml whose rule for a host names a
// PGP key fails policy check, so the minter loads no trust: it starts, says why in its log, and
// answers a valid token 503 rather than encrypt to fewer recipients than the rule lists.
func TestMint_F29_NonAgeRecipientRule(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent-cloud", nil)
	f.repo.WriteFile(".sops.yaml", []byte("creation_rules:\n  - path_regex: '^hosts/app-host-01/'\n    age: '"+f.host+","+f.opAge+"'\n    pgp: 'FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4'\n"))
	f.repo.StampPolicy()
	f.sign()
	m := f.start()
	r := m.Mint(tok, []byte(secretWith(okSecret)))
	if r.Status != 503 || decodeError(t, r).Error != "not_ready" {
		t.Fatalf("mint: %d %s", r.Status, r.Body)
	}
	if out := string(m.Output()); !strings.Contains(out, `"event":"not_ready"`) || !strings.Contains(out, "pgp") {
		t.Errorf("the log does not say why:\n%s", out)
	}
}

// TestMint_5_4_InternalErrorNoFiles: edge case, and all or nothing on the wire. ssh-keygen signs
// the first secret's receipt and fails the second's: the answer is 500 internal with the generic
// detail and no file, and the cause is in the log only.
func TestMint_5_4_InternalErrorNoFiles(t *testing.T) {
	f := newFixture(t)
	f.fakeSSHKeygen("MYAPP_FAIL")
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	r := m.Mint(tok, []byte(`{"host":"app-host-01","service":"myapp","secrets":[
 {"name":"MYAPP_OK","type":"hex","bytes":16,"rotation":"allowed"},
 {"name":"MYAPP_FAIL","type":"hex","bytes":16,"rotation":"allowed"}]}`))
	e := decodeError(t, r)
	if r.Status != 500 || e.Error != "internal" || e.Detail != "internal error" {
		t.Fatalf("mint: %d %s", r.Status, r.Body)
	}
	for _, v := range []string{"sops", "MYAPP_OK", "ssh-keygen", "secrets[1]"} {
		if strings.Contains(string(r.Body), v) {
			t.Errorf("the response says %q: %s", v, r.Body)
		}
	}
	m.WaitEvents("mint", 1)
	l := logLines(t, m, "mint")
	if len(l) != 1 || l[0]["outcome"] != "failed" || !strings.Contains(asString(l[0]["cause"]), "secrets[1]: signing the receipt") || l[0]["secrets"] != nil {
		t.Errorf("mint line: %v", l)
	}
}
