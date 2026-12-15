package serve_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// Milestone 5 phase 4: the audit record (spec User Story 5, contract audit-log.md).

func requestID(t *testing.T, r testkit.Response) string {
	t.Helper()
	var v struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(r.Body, &v); err != nil || v.RequestID == "" {
		t.Fatalf("no request_id in %d %s", r.Status, r.Body)
	}
	return v.RequestID
}

func withID(lines []map[string]any, event, rid string) []map[string]any {
	var out []map[string]any
	for _, l := range lines {
		if l["event"] == event && l["request_id"] == rid {
			out = append(out, l)
		}
	}
	return out
}

// TestServe_US5_AC1_OneMintEventPerRequest: every request with a valid token, whatever its
// outcome, is exactly one mint event on stdout and one in audit.jsonl, the same line (N18).
func TestServe_US5_AC1_OneMintEventPerRequest(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent", nil)
	m := f.start()
	cases := []struct {
		name, contentType, body string
		status                  int
		outcome, code           string
	}{
		{"minted", "application/json", oneSecret, 201, "minted", ""},
		{"dry run", "application/json", strings.Replace(oneSecret, `"secrets"`, `"dry_run":true,"secrets"`, 1), 200, "validated", ""},
		{"invalid", "application/json", `{"host":"app-host-01"}`, 400, "refused", "invalid_request"},
		{"host not permitted", "application/json", strings.Replace(oneSecret, "app-host-01", "app-host-02", 1), 403, "refused", "host_not_permitted"},
		{"media type", "text/plain", oneSecret, 415, "refused", "unsupported_media_type"},
	}
	ids := map[string]string{}
	for _, c := range cases {
		r := m.Do("POST", "/v1/mint", tok, c.contentType, []byte(c.body))
		if r.Status != c.status {
			t.Fatalf("%s: %d %s", c.name, r.Status, r.Body)
		}
		ids[c.name] = requestID(t, r)
	}
	m.WaitEvents("mint", len(cases))
	stdout, file := m.LogLines(), m.AuditLines()
	for _, c := range cases {
		out, in := withID(stdout, "mint", ids[c.name]), withID(file, "mint", ids[c.name])
		if len(out) != 1 || len(in) != 1 {
			t.Fatalf("%s: %d mint lines on stdout, %d in audit.jsonl, want 1 and 1", c.name, len(out), len(in))
		}
		o, _ := json.Marshal(out[0])
		i, _ := json.Marshal(in[0])
		if string(o) != string(i) {
			t.Errorf("%s: stdout and audit.jsonl differ:\n%s\n%s", c.name, o, i)
		}
		if in[0]["outcome"] != c.outcome || (c.code != "" && in[0]["error"] != c.code) || in[0]["token_id"] == nil {
			t.Errorf("%s: %v", c.name, in[0])
		}
	}
	if len(file) != len(cases) {
		t.Errorf("audit.jsonl holds %d lines, want only the %d mints: %v", len(file), len(cases), file)
	}
	if len(m.AttemptLines()) != 0 {
		t.Errorf("valid-token requests reached attempts.jsonl: %v", m.AttemptLines())
	}
}

// TestServe_US5_AC6_AttemptsNotInAudit: requests refused before a valid token are refused
// attempts, on stdout and in attempts.jsonl, never in audit.jsonl; past the address's
// auth_failures_per_ip_per_minute they are counted into a summary instead (N18, N20, US5 AC7),
// and the address gate answers them 429 (FR-005).
func TestServe_US5_AC6_AttemptsNotInAudit(t *testing.T) {
	f := newFixture(t)
	f.config += "limits:\n  auth_failures_per_ip_per_minute: 3\n"
	m := f.start()
	const n = 8
	for i := 0; i < n; i++ {
		want := 401
		if i >= 3 {
			want = 429
		}
		if r := m.Mint(aToken, []byte(oneSecret)); r.Status != want {
			t.Fatalf("junk token %d: %d, want %d", i, r.Status, want)
		}
	}
	m.Stop() // ends the minute: its summary is written at shutdown
	singles, counted := 0, 0
	for _, l := range m.AttemptLines() {
		switch l["event"] {
		case "attempt":
			singles++
			// rate_limited only if a minute boundary fell after the gate closed
			okErr := (l["error"] == "unauthorized" && l["reason"] == "unknown token id") || l["error"] == "rate_limited"
			if l["client"] != "127.0.0.1" || l["path"] != "/v1/mint" || !okErr {
				t.Errorf("attempt: %v", l)
			}
		case "attempts_summary":
			counted += int(l["count"].(float64))
			if l["client"] != "127.0.0.1" || l["errors"].(map[string]any)["unauthorized"] != nil || l["minute"] == nil {
				t.Errorf("summary: %v", l)
			}
		default:
			t.Errorf("attempts.jsonl holds %v", l)
		}
	}
	// A minute boundary during the test may split them, but never lose one.
	if singles < 3 || singles+counted != n {
		t.Fatalf("%d single attempts and %d counted, want 3 and %d in all:\n%s", singles, counted, n, m.Output())
	}
	if len(logLines(t, m, "attempt")) != singles || len(logLines(t, m, "attempts_summary")) == 0 {
		t.Errorf("stdout does not carry the same attempt lines:\n%s", m.Output())
	}
	if lines := m.AuditLines(); len(lines) != 0 {
		t.Errorf("refused attempts reached audit.jsonl: %v", lines)
	}
}

// TestServe_US5_AC5_AuditUnwritableMintContinues: when audit.jsonl cannot be written, minting
// goes on, the event still reaches stdout, and the failure is logged once until a write
// succeeds again.
func TestServe_US5_AC5_AuditUnwritableMintContinues(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent", nil)
	blocker := filepath.Join(f.data, "audit.jsonl")
	if err := os.Mkdir(blocker, 0o700); err != nil { // a directory where the file should be
		t.Fatal(err)
	}
	m := f.start()
	mintOK(t, m, tok, oneSecret)
	mintOK(t, m, tok, oneSecret)
	m.WaitEvents("mint", 2)
	// The failure line follows the mint line it belongs to, so wait for it too.
	m.WaitEvents("audit_write_failed", 1)
	if l := logLines(t, m, "audit_write_failed"); len(l) != 1 || l[0]["file"] != "audit.jsonl" || l[0]["error"] == nil {
		t.Fatalf("audit_write_failed lines: %v\n%s", l, m.Output())
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	mintOK(t, m, tok, oneSecret)
	m.WaitEvents("mint", 3)
	if n := len(m.AuditLines()); n != 1 {
		t.Fatalf("after the fix, audit.jsonl holds %d lines, want the next mint", n)
	}
	if err := os.Rename(blocker, blocker+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	mintOK(t, m, tok, oneSecret)
	m.WaitEvents("mint", 4)
	m.WaitEvents("audit_write_failed", 2)
	if l := logLines(t, m, "audit_write_failed"); len(l) != 2 {
		t.Fatalf("a new failure after a success was not logged: %d lines", len(l))
	}
	os.Remove(blocker)
}

// TestServe_US5_AC2_MinterEchoesAdminChange: an admin command run beside the minter writes its
// event to audit.jsonl; the minter notices at its next check and logs the same change to
// stdout only, with source seen_by_minter (N19, FR-017).
func TestServe_US5_AC2_MinterEchoesAdminChange(t *testing.T) {
	f := newFixture(t)
	m := f.start()
	f.createToken("agent-a", "--hosts", "app-host-01")
	created := hup(t, m, "token_created")
	if created["token_name"] != "agent-a" || created["source"] != "seen_by_minter" || created["token_id"] == nil {
		t.Fatalf("token_created echo: %v", created)
	}
	id := created["token_id"].(string)
	if res := f.tokenRun("revoke", id); res.Code != 0 {
		t.Fatalf("revoke: %d %s", res.Code, res.Stderr)
	}
	if ev := hup(t, m, "token_revoked"); ev["token_id"] != id || ev["source"] != "seen_by_minter" {
		t.Fatalf("token_revoked echo: %v", ev)
	}
	k := testkit.NewOperatorKey(t)
	if res := testkit.Run(t, f.data, "operator-key", "add", "--data-dir", f.data, "--name", "bob", k.PublicKey); res.Code != 0 {
		t.Fatalf("operator-key add: %d %s", res.Code, res.Stderr)
	}
	if ev := hup(t, m, "operator_key_added"); ev["key_name"] != "bob" || ev["source"] != "seen_by_minter" {
		t.Fatalf("operator_key_added echo: %v", ev)
	}
	m.Signal(syscall.SIGHUP) // an unchanged check echoes nothing again
	m.Stop()
	for _, e := range []string{"token_created", "token_revoked", "operator_key_added"} {
		if n := len(m.LogLinesOf(e)); n != 1 {
			t.Errorf("%d %s lines on stdout, want 1", n, e)
		}
		var inFile int
		for _, l := range m.AuditLines() {
			if l["event"] == e {
				inFile++
				if l["source"] != "command" {
					t.Errorf("the minter wrote its echo to audit.jsonl: %v", l)
				}
			}
		}
		if inFile != 1 {
			t.Errorf("%d %s lines in audit.jsonl, want the command's one", inFile, e)
		}
	}
}

// TestServe_L3_AuditEventsShownAtAnyLevel: at log.level error, audit events (mint, config_reload)
// and the minter's echo of an admin change still reach stdout (phase 4 review L3). The minter
// starts at the default level, because the test kit waits for the info-level ready line, and is
// moved to level error by a reload.
func TestServe_L3_AuditEventsShownAtAnyLevel(t *testing.T) {
	f := newFixture(t)
	tok := f.storeToken("agent", nil)
	m := f.start()
	m.WriteConfig(f.config + "log:\n  level: error\n")
	hup(t, m, "config_reload")
	mints := len(m.LogLinesOf("mint"))
	mintOK(t, m, tok, oneSecret)
	m.WaitLog("mint", mints, hupWait)
	reloads := len(m.LogLinesOf("config_reload"))
	k := testkit.NewOperatorKey(t)
	if res := testkit.Run(t, f.data, "operator-key", "add", "--data-dir", f.data, "--name", "bob", k.PublicKey); res.Code != 0 {
		t.Fatalf("operator-key add: %d %s", res.Code, res.Stderr)
	}
	hup(t, m, "operator_key_added")
	if l := m.LogLinesOf("config_reload"); len(l) != reloads+1 {
		t.Fatalf("config_reload for the operator key change at level error: %v", l)
	}
}
