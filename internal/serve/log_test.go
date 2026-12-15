package serve

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/StudlySpud/mintmark/internal/config"
)

// TestLogger_M1_AuditFailingSetAndCleared: a failed write to audit.jsonl sets AuditFailing, which
// /readyz shows as audit_write_failing; the next successful write clears it. A failing
// attempts.jsonl does not set it (FR-018, phase 4 review M1).
func TestLogger_M1_AuditFailingSetAndCleared(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	l := NewLogger(&out, config.LevelInfo)
	l.SetRecordDir(dir)
	if l.AuditFailing() {
		t.Fatal("failing before any write")
	}
	l.Audit(config.LevelInfo, "mint", F("outcome", "ok"))
	if l.AuditFailing() {
		t.Fatal("failing after a good write")
	}

	attempts := filepath.Join(dir, "attempts.jsonl")
	if err := os.Mkdir(attempts, 0o700); err != nil { // a directory where the file should be
		t.Fatal(err)
	}
	l.Attempt(config.LevelWarn, "attempt", F("outcome", "unauthorized"))
	if l.AuditFailing() {
		t.Fatal("a failing attempts.jsonl set audit_write_failing")
	}

	auditFile := filepath.Join(dir, "audit.jsonl")
	if err := os.Rename(auditFile, auditFile+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(auditFile, 0o700); err != nil {
		t.Fatal(err)
	}
	l.Audit(config.LevelInfo, "mint", F("outcome", "ok"))
	if !l.AuditFailing() {
		t.Fatal("a failed audit.jsonl write did not set audit_write_failing")
	}
	l.Audit(config.LevelInfo, "mint", F("outcome", "ok"))
	if !l.AuditFailing() {
		t.Fatal("cleared while still failing")
	}

	if err := os.Remove(auditFile); err != nil {
		t.Fatal(err)
	}
	l.Audit(config.LevelInfo, "mint", F("outcome", "ok"))
	if l.AuditFailing() {
		t.Fatal("still failing after a good write")
	}
}
