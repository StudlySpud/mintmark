package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// minterKey reads the running minter's signing key as /v1/signing-key gives it.
func minterKey(t *testing.T, e *mintEnv) (fp, line string) {
	t.Helper()
	res := e.minter.Do("GET", "/v1/signing-key", "", "", nil)
	var k struct {
		Fingerprint    string `json:"fingerprint"`
		AllowedSigners string `json:"allowed_signers"`
	}
	if err := json.Unmarshal(res.Body, &k); err != nil {
		t.Fatal(err)
	}
	return k.Fingerprint, k.AllowedSigners
}

// TestTrustAdd_US4: the right --fingerprint adds exactly the minter's line, named for the
// minter (AC1); a wrong one is refused showing both (AC2); a key already present, or a name used
// by another key, is refused (AC3); with no fingerprint and no terminal it refuses; --dry-run
// writes nothing; a file's mode is kept.
func TestTrustAdd_US4(t *testing.T) {
	e := newMintEnv(t)
	fp, line := minterKey(t, e)
	dir := t.TempDir()
	out := filepath.Join(dir, "allowed_signers")
	add := func(args ...string) result {
		t.Helper()
		r := mm(t, append([]string{"trust", "add", "--server", e.minter.URL, "--out", out}, args...)...)
		testkit.CheckNoLeak(t, []byte(r.stdout), []byte(r.stderr))
		return r
	}

	r := add()
	wantCode(t, r, exitCannotRun, "no fingerprint, no terminal")
	wantOut(t, r, "no fingerprint", "give --fingerprint", "Nothing was written")

	r = add("--dry-run")
	wantCode(t, r, exitOK, "dry run")
	wantOut(t, r, "dry run", "minter: mint-01", fp, "signing-key show", "Dry run")
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a dry run wrote the file")
	}

	wrong := "SHA256:" + strings.Repeat("A", 43)
	r = add("--fingerprint", wrong)
	wantCode(t, r, exitFailed, "wrong fingerprint")
	wantOut(t, r, "wrong fingerprint", fp, wrong, "Nothing was written")
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused add wrote the file")
	}

	r = add("--fingerprint", fp)
	wantCode(t, r, exitOK, "add")
	wantOut(t, r, "add", "added the minter mint-01's key "+fp)
	got, err := os.ReadFile(out)
	if err != nil || string(got) != line+"\n" || !strings.HasPrefix(line, `mint-01 namespaces="mintmark/v1" `+testkit.HybridKeyType+" ") {
		t.Fatalf("file %q (%v), want exactly %q", got, err, line+"\n")
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o644 {
		t.Errorf("new file mode %v, want 0644", fi.Mode().Perm())
	}

	// The same line already there: nothing to do, exit 0, so a re-run setup script passes.
	r = add("--fingerprint", fp)
	wantCode(t, r, exitOK, "already pinned")
	wantOut(t, r, "already pinned", "already pinned", "nothing to do")
	if b, _ := os.ReadFile(out); string(b) != line+"\n" {
		t.Errorf("a re-run changed the file:\n%s", b)
	}

	// The same key under another name: a conflict, exit 1.
	key := line[strings.Index(line, testkit.HybridKeyType):]
	if err := os.WriteFile(out, []byte(`mint-09 namespaces="mintmark/v1" `+key+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r = add("--fingerprint", fp)
	wantCode(t, r, exitFailed, "same key, other name")
	wantOut(t, r, "same key, other name", "already in", "fix that line by hand")

	// The file changed while the key was fetched: nothing is written (phase 4 review L2).
	if err := os.WriteFile(out, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	trustBeforeWrite = func() { os.WriteFile(out, []byte("# edited meanwhile\n"), 0o644) }
	r = add("--fingerprint", fp)
	trustBeforeWrite = nil
	wantCode(t, r, exitCannotRun, "changed meanwhile")
	wantOut(t, r, "changed meanwhile", "changed while waiting", "run again")
	if b, _ := os.ReadFile(out); string(b) != "# edited meanwhile\n" {
		t.Errorf("the edit was lost:\n%s", b)
	}

	// The name used by another key: a file holding another key for mint-01, mode 0640, kept.
	_, other := testkit.NewSigningKey(t)
	clash := testkit.AllowedSigner("mint-01", other) + "\n"
	if err := os.WriteFile(out, []byte(clash), 0o640); err != nil {
		t.Fatal(err)
	}
	r = add("--fingerprint", fp)
	wantCode(t, r, exitFailed, "name clash")
	wantOut(t, r, "name clash", "the name mint-01 is already used", "Replacing the minter's")
	if b, _ := os.ReadFile(out); string(b) != clash {
		t.Errorf("a refused add changed the file:\n%s", b)
	}

	// Another minter's key in the file: the line is appended, the mode kept.
	if err := os.WriteFile(out, []byte(testkit.AllowedSigner("mint-02", other)), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(out, 0o640); err != nil {
		t.Fatal(err)
	}
	r = add("--fingerprint", fp)
	wantCode(t, r, exitOK, "append")
	b, _ := os.ReadFile(out)
	if want := testkit.AllowedSigner("mint-02", other) + "\n" + line + "\n"; string(b) != want {
		t.Errorf("file:\n%s\nwant:\n%s", b, want)
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, want 0640 kept", fi.Mode().Perm())
	}
}

// TestTrustAdd_US4_Terminal: with no --fingerprint, a terminal answer of yes adds the line and
// anything else writes nothing.
func TestTrustAdd_US4_Terminal(t *testing.T) {
	e := newMintEnv(t)
	_, line := minterKey(t, e)
	out := filepath.Join(t.TempDir(), "allowed_signers")
	env := []string{"MINTMARK_ALLOW_HTTP=", "HTTPS_PROXY=", "HTTP_PROXY=", "https_proxy=", "http_proxy="}
	no := testkit.RunPTY(t, t.TempDir(), env, "n\n", testkit.Binary(t), "trust", "add", "--server", e.minter.URL, "--out", out)
	if no.ExitCode != exitFailed || !strings.Contains(string(no.Transcript), "Proceed? [y/N]") {
		t.Fatalf("declined: exit %d\n%s", no.ExitCode, no.Transcript)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a declined add wrote the file")
	}
	yes := testkit.RunPTY(t, t.TempDir(), env, "yes\n", testkit.Binary(t), "trust", "add", "--server", e.minter.URL, "--out", out)
	if yes.ExitCode != exitOK {
		t.Fatalf("yes: exit %d\n%s", yes.ExitCode, yes.Transcript)
	}
	if b, _ := os.ReadFile(out); string(b) != line+"\n" {
		t.Errorf("file %q", b)
	}
}

// TestTrustAdd_US4_BadServers: an answer that is not exactly a signing key, a redirect, and
// plain http:// to another machine are refused with exit 2, writing nothing.
func TestTrustAdd_US4_BadServers(t *testing.T) {
	e := newMintEnv(t)
	good := e.minter.Do("GET", "/v1/signing-key", "", "", nil).Body
	var k map[string]string
	if err := json.Unmarshal(good, &k); err != nil {
		t.Fatal(err)
	}
	with := func(field, value string) []byte {
		m := map[string]string{}
		for a, b := range k {
			m[a] = b
		}
		m[field] = value
		b, _ := json.Marshal(m)
		return b
	}
	out := filepath.Join(t.TempDir(), "allowed_signers")
	for name, h := range map[string]http.HandlerFunc{
		"wrong fingerprint": jsonAnswer(with("fingerprint", "SHA256:"+strings.Repeat("B", 43))),
		"line with another namespace": jsonAnswer(with("allowed_signers",
			strings.Replace(k["allowed_signers"], `namespaces="mintmark/v1"`, `namespaces="mintmark/v1,file"`, 1))),
		"key with a comment": jsonAnswer(with("public_key", k["public_key"]+" x")),
		"unknown field":      jsonAnswer([]byte(strings.Replace(string(good), "{", `{"extra":1,`, 1))),
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, e.minter.URL+"/v1/signing-key", http.StatusFound)
		},
	} {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(h)
			t.Cleanup(ts.Close)
			r := mm(t, "trust", "add", "--server", ts.URL, "--out", out, "--fingerprint", k["fingerprint"])
			wantCode(t, r, exitCannotRun, name)
			wantOut(t, r, name, "nothing was written")
			if _, err := os.Stat(out); err == nil {
				t.Fatal("the file was written")
			}
		})
	}
	r := mm(t, "trust", "add", "--server", "http://192.0.2.1:8788", "--out", out, "--fingerprint", k["fingerprint"])
	wantCode(t, r, exitCannotRun, "plain http")
	wantOut(t, r, "plain http", "http://")
}

func jsonAnswer(body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}
}
