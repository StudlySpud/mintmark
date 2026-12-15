package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

// fakeMinter answers /readyz with a body the test sets, as a minter would.
type fakeMinter struct {
	mu     sync.Mutex
	status int
	body   string
	hits   int
	srv    *httptest.Server
}

func newFakeMinter(t *testing.T) *fakeMinter {
	t.Helper()
	f := &fakeMinter{status: 200}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits++
		if r.URL.Path != "/readyz" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(f.status)
		fmt.Fprint(w, f.body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeMinter) set(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.body = status, body
}

func fileSHA(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// readyzBody is a /readyz answer naming the given hashes; ready sets every check.
func readyzBody(ready bool, serial int, policySHA, sopsSHA string) string {
	check := "ok"
	if !ready {
		check = "failing"
	}
	pol, sops := "null", "null"
	if policySHA != "" {
		pol = fmt.Sprintf(`{"path":"/config/policy.yaml","serial":%d,"sha256":"%s","signer":"alice"}`, serial, policySHA)
	}
	if sopsSHA != "" {
		sops = fmt.Sprintf(`{"path":"/repo/.sops.yaml","sha256":"%s","signer":"alice"}`, sopsSHA)
	}
	return fmt.Sprintf(`{"ready":%v,"name":"mint-01","checks":{"config":"ok","operator_keys":"ok","policy":"%s","recipients":"ok","signing_key":"ok","token_store":"ok"},`+
		`"policy":%s,"sops_config":%s,"tls":null,"audit_file_bytes":0,"warnings":[]}`, ready, check, pol, sops)
}

// statusRepo is an operator repository and its two files' hashes.
func statusRepo(t *testing.T) (r *sealRepo, pol, sops string) {
	t.Helper()
	r = newSealRepo(t)
	return r, fileSHA(t, r.Path(".mintmark/policy.yaml")), fileSHA(t, r.Path(".sops.yaml"))
}

func (r *sealRepo) status(t *testing.T, args ...string) result {
	t.Helper()
	return mm(t, append([]string{"minter-status", "--policy", r.Path(".mintmark/policy.yaml"), "--sops-config", r.Path(".sops.yaml")}, args...)...)
}

// TestMinterStatus_US7_AC1_UpToDate: both files match what the minter has loaded and it is
// ready: each says up to date, exit 0 (F82).
func TestMinterStatus_US7_AC1_UpToDate(t *testing.T) {
	r, pol, sops := statusRepo(t)
	m := newFakeMinter(t)
	m.set(200, readyzBody(true, 7, pol, sops))
	res := r.status(t, "--server", m.srv.URL)
	wantCode(t, res, exitOK, "up to date")
	wantOut(t, res, "up to date", "policy:      up to date (serial 7, sha256 "+pol[:12]+"…)", ".sops.yaml:  up to date (sha256 "+sops[:12]+"…)",
		"ready and has loaded")
	// From the repository, the files are found as the operator commands find them.
	t.Chdir(r.Dir)
	wantCode(t, mm(t, "minter-status", "--server", m.srv.URL+"/"), exitOK, "found in the repository")
}

// TestMinterStatus_US7_AC2_OutOfDate: each file that differs is named with both hashes (and
// the policy with both serials), with the runbook; exit 1.
func TestMinterStatus_US7_AC2_OutOfDate(t *testing.T) {
	r, pol, sops := statusRepo(t)
	old := strings.Repeat("ab", 32)
	m := newFakeMinter(t)
	m.set(200, readyzBody(true, 3, pol, old))
	res := r.status(t, "--server", m.srv.URL)
	wantCode(t, res, exitFailed, ".sops.yaml behind")
	wantOut(t, res, ".sops.yaml behind", ".sops.yaml:  OUT OF DATE: minter has abababababab…, local is "+sops[:12]+"…",
		"still encrypts to the old recipients", `"Updating the minter after a re-key"`)
	m.set(200, readyzBody(true, 3, old, sops))
	res = r.status(t, "--server", m.srv.URL)
	wantCode(t, res, exitFailed, "policy behind")
	wantOut(t, res, "policy behind", "policy:      OUT OF DATE: minter has serial 3, sha256 abababababab…; local is serial ", pol[:12],
		"has not loaded the new policy")
}

// TestMinterStatus_NotReady: a minter that is not ready is said to be, with its failing checks,
// and exits 1 even when its files match.
func TestMinterStatus_NotReady(t *testing.T) {
	r, _, _ := statusRepo(t)
	m := newFakeMinter(t)
	m.set(503, readyzBody(false, 0, "", ""))
	res := r.status(t, "--server", m.srv.URL)
	wantCode(t, res, exitFailed, "not ready")
	wantOut(t, res, "not ready", "policy:      the minter has none loaded", "NOT READY: failing policy", "mints nothing")
}

// TestMinterStatus_Unreachable: nothing answering, or something other than a minter, is exit 2.
func TestMinterStatus_Unreachable(t *testing.T) {
	r, _, _ := statusRepo(t)
	m := newFakeMinter(t)
	url := m.srv.URL
	m.srv.Close()
	res := r.status(t, "--server", url)
	wantCode(t, res, exitCannotRun, "nothing answering")
	wantOut(t, res, "nothing answering", "did not answer")
	m2 := newFakeMinter(t)
	m2.set(404, "")
	wantCode(t, r.status(t, "--server", m2.srv.URL), exitCannotRun, "404")
	m2.set(200, readyzBody(false, 0, "", "")) // a status that disagrees with the body
	wantCode(t, r.status(t, "--server", m2.srv.URL), exitCannotRun, "200 with ready false")
}

// TestMinterStatus_StrictParse: an answer with an unknown field, a missing one, a wrong type,
// trailing data or a malformed hash is refused, exit 2: the server's answer is untrusted input.
func TestMinterStatus_StrictParse(t *testing.T) {
	r, pol, sops := statusRepo(t)
	good := readyzBody(true, 7, pol, sops)
	m := newFakeMinter(t)
	m.set(200, good)
	wantCode(t, r.status(t, "--server", m.srv.URL), exitOK, "the good body")
	for name, body := range map[string]string{
		"unknown field":   strings.Replace(good, `"warnings":[]`, `"warnings":[],"extra":1`, 1),
		"missing field":   strings.Replace(good, `,"tls":null`, "", 1),
		"wrong type":      strings.Replace(good, `"audit_file_bytes":0`, `"audit_file_bytes":"0"`, 1),
		"serial a string": strings.Replace(good, `"serial":7`, `"serial":"7"`, 1),
		"no serial":       strings.Replace(good, `"serial":7,`, "", 1),
		"trailing data":   good + `{}`,
		"short hash":      strings.Replace(good, pol, pol[:40], 1),
		"not JSON":        "ok\n",
	} {
		m.set(200, body)
		res := r.status(t, "--server", m.srv.URL)
		if res.code != exitCannotRun || !strings.Contains(res.stderr, "does not parse") {
			t.Errorf("%s: exit %d\n%s", name, res.code, res.all())
		}
	}
}

// TestMinterStatus_US7_AC4_HTTPRefused: plain http:// to another machine is refused before any
// request, unless --allow-http; to this machine it is allowed. Usage errors are exit 2.
func TestMinterStatus_US7_AC4_HTTPRefused(t *testing.T) {
	r, _, _ := statusRepo(t)
	for _, u := range []string{"http://mint.example.com", "http://192.0.2.10:8080"} {
		res := r.status(t, "--server", u)
		wantCode(t, res, exitCannotRun, u)
		wantOut(t, res, u, "plain http://", "--allow-http")
	}
	for _, args := range [][]string{{}, {"--server", "ftp://mint.example.com"}, {"--server", "https://user:pw@mint.example.com"},
		{"--server", "https://mint.example.com/?x=1"}, {"--server", "mint.example.com"}, {"--server", "https://a", "extra"}} {
		wantCode(t, r.status(t, args...), exitCannotRun, fmt.Sprint(args))
	}
	m := newFakeMinter(t)
	m.set(503, readyzBody(false, 0, "", ""))
	wantCode(t, r.status(t, "--server", m.srv.URL), exitFailed, "http to loopback")
	m.mu.Lock()
	hits := m.hits
	m.mu.Unlock()
	if hits != 1 {
		t.Errorf("%d requests reached the fake minter, want only the loopback one", hits)
	}
	if res := r.status(t, "--server", "http://localhost:1", "--allow-http"); res.code != exitCannotRun || !strings.Contains(res.stderr, "did not answer") {
		t.Errorf("--allow-http to a closed port: %d %s", res.code, res.all())
	}
}
