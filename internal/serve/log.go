package serve

import (
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/StudlySpud/mintmark/internal/audit"
	"github.com/StudlySpud/mintmark/internal/config"
)

// Logger writes the minter's log: one JSON object per line on standard output, with ts, level
// and event first and the event's fields after, in the order given (contract
// mintmark-config.md, Logs). Callers pass only fields the contract names; none carries a request
// body, header value or generated value (N2). Audit events and refused attempts also go to the
// data directory's record files (Audit, Attempt; contract audit-log.md), whatever the level.
type Logger struct {
	mu     sync.Mutex
	w      io.Writer
	level  atomic.Int32 // a reload may change it while requests log (F30)
	now    func() time.Time
	dir    string          // the data directory of the record files; "" until set, none written
	failed map[string]bool // record files whose last write failed, logged once until one succeeds
}

var levels = map[string]int{config.LevelDebug: 0, config.LevelInfo: 1, config.LevelWarn: 2, config.LevelError: 3}

// NewLogger logs to w at level and above.
func NewLogger(w io.Writer, level string) *Logger {
	l := &Logger{w: w, now: time.Now, failed: map[string]bool{}}
	l.SetLevel(level)
	return l
}

// SetLevel changes the level; an unknown one is info, as at startup.
func (l *Logger) SetLevel(level string) {
	n, ok := levels[level]
	if !ok {
		n = levels[config.LevelInfo]
	}
	l.level.Store(int32(n))
}

// SetRecordDir makes Audit and Attempt also append to the record files in dir. Called once, at
// startup, before any request.
func (l *Logger) SetRecordDir(dir string) { l.dir = dir }

// Field is one key and value of a log line.
type Field = audit.Field

// F makes a Field.
func F(key string, value any) Field { return audit.F(key, value) }

func (l *Logger) shown(level string) bool { return int32(levels[level]) >= l.level.Load() }

func (l *Logger) write(b []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.Write(b)
}

// Log writes one line, if level is at or above the logger's.
func (l *Logger) Log(level, event string, fields ...Field) {
	if !l.shown(level) {
		return
	}
	l.write(audit.Line(l.now(), level, event, fields...))
}

// Audit logs an audit event and appends the same line to audit.jsonl (contract audit-log.md).
// Both get it at any log level: an audit event is never filtered out (phase 4 review L3).
func (l *Logger) Audit(level, event string, fields ...Field) {
	l.record(audit.AuditFile, level, event, fields)
}

// Attempt logs a refused attempt or a summary of them and appends it to attempts.jsonl.
func (l *Logger) Attempt(level, event string, fields ...Field) {
	l.record(audit.AttemptsFile, level, event, fields)
}

// record writes the line to stdout (if its level is shown) and to file. A failed append never
// stops the caller: it is logged once as audit_write_failed until a write to that file
// succeeds again (FR-018, US5 scenario 5).
func (l *Logger) record(file, level, event string, fields []Field) {
	b := audit.Line(l.now(), level, event, fields...)
	if file == audit.AuditFile || l.shown(level) {
		l.write(b)
	}
	if l.dir == "" {
		return
	}
	err := audit.Append(l.dir, file, b)
	l.mu.Lock()
	was := l.failed[file]
	l.failed[file] = err != nil
	l.mu.Unlock()
	if err != nil && !was {
		l.write(audit.Line(l.now(), config.LevelError, "audit_write_failed", F("file", file), F("error", audit.Kind(err)),
			F("action", "events still go to this log; free space or fix the data directory's permissions, and writes resume by themselves")))
	}
}

// AuditFailing reports whether this minter's last write to audit.jsonl failed: /readyz shows it
// as the warning audit_write_failing until a write succeeds (FR-018, phase 4 review M1). Only the
// minter's own writes count; an admin command's write to the file does not clear it.
func (l *Logger) AuditFailing() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.failed[audit.AuditFile]
}

// Echo logs a line at any log level, on stdout only: the minter's echo of an admin command's
// audit event, which the command wrote to audit.jsonl itself (research R6, phase 4 review L3).
func (l *Logger) Echo(level, event string, fields ...Field) {
	l.write(audit.Line(l.now(), level, event, fields...))
}

// Info logs at info level.
func (l *Logger) Info(event string, fields ...Field) { l.Log(config.LevelInfo, event, fields...) }

// Warn logs at warn level.
func (l *Logger) Warn(event string, fields ...Field) { l.Log(config.LevelWarn, event, fields...) }
