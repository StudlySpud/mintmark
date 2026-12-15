// Package audit writes the minter's two record files in its data directory (milestone 5,
// contract audit-log.md, product spec N18 to N20): audit.jsonl, every event made with a valid
// token and every administrative change, never rotated; and attempts.jsonl, refused attempts
// before a valid token, rotated at 10 MiB with five older files kept. The minter and the admin
// commands run through docker exec append at once, so every append and rotation happens under
// an exclusive flock on audit.lock. Lines are one JSON object each and never carry a value,
// token, token hash, request body or key (N2): callers pass only fields the contract names.
package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// The data directory's files (data-model.md Data directory, additions).
const (
	AuditFile    = "audit.jsonl"
	AttemptsFile = "attempts.jsonl"
	LockFile     = "audit.lock"
)

// RotateAt is the size at or past which attempts.jsonl is rotated before the next append, and
// Keep how many rotated files are kept (attempts.jsonl.1 to .5).
const (
	RotateAt = 10 << 20
	Keep     = 5
)

// Field is one key and value of a line, written in the order given.
type Field struct {
	Key   string
	Value any
}

// F makes a Field.
func F(key string, value any) Field { return Field{key, value} }

// Line formats one JSON line: ts, level and event first, then the fields (contract
// mintmark-config.md, Logs). A value that cannot be marshalled is written as a fixed text.
func Line(ts time.Time, level, event string, fields ...Field) []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	write := func(k string, v any) {
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		vb, err := json.Marshal(v)
		if err != nil {
			vb, _ = json.Marshal("unloggable value")
		}
		b.Write(kb)
		b.WriteByte(':')
		b.Write(vb)
	}
	write("ts", ts.UTC().Format(time.RFC3339Nano))
	write("level", level)
	write("event", event)
	for _, f := range fields {
		write(f.Key, f.Value)
	}
	b.WriteString("}\n")
	return b.Bytes()
}

// Event appends one audit event, made now, to dataDir's audit.jsonl: what the admin commands
// call once their change is durable (research R6).
func Event(dataDir, level, event string, fields ...Field) error {
	return Append(dataDir, AuditFile, Line(time.Now(), level, event, fields...))
}

// Append writes line, one JSON object ending in a newline, to file (AuditFile or AttemptsFile)
// in dataDir, under the lock, creating the file with mode 0600. Before appending to
// attempts.jsonl it rotates it when it holds RotateAt bytes or more.
func Append(dataDir, file string, line []byte) error {
	if file != AuditFile && file != AttemptsFile {
		return fmt.Errorf("audit: unknown file %q", file)
	}
	unlock, err := lock(dataDir)
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(dataDir, file)
	if file == AttemptsFile {
		if err := rotate(path); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	size := fi.Size()
	// A line cut short (a crash mid-write) is ended here, so it stands alone and this one parses
	// (phase 4 review L1).
	if size > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, size-1); err != nil {
			f.Close()
			return err
		}
		if last[0] != '\n' {
			line = append([]byte{'\n'}, line...)
		}
	}
	if _, err := f.Write(line); err != nil {
		// Whatever part of the line reached the file is taken back, so the next append does not
		// continue it. Only this write's own bytes are removed.
		_ = f.Truncate(size)
		f.Close()
		return err
	}
	return f.Close()
}

// rotate moves path to path.1, path.1 to path.2 and so on, dropping path.5, when path holds
// RotateAt bytes or more. Called with the lock held.
func rotate(path string) error {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Size() < RotateAt {
		return nil
	}
	if err := os.Remove(rotated(path, Keep)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for i := Keep - 1; i >= 1; i-- {
		if err := os.Rename(rotated(path, i), rotated(path, i+1)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return os.Rename(path, rotated(path, 1))
}

func rotated(path string, i int) string { return path + "." + strconv.Itoa(i) }

// lock takes the exclusive lock on dataDir's audit.lock, waiting for it.
func lock(dataDir string) (func(), error) {
	p := filepath.Join(dataDir, LockFile)
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// Kind names a write failure without its text, for the audit_write_failed log line.
func Kind(err error) string {
	switch {
	case errors.Is(err, unix.ENOSPC), errors.Is(err, unix.EDQUOT):
		return "no space left"
	case errors.Is(err, fs.ErrPermission), errors.Is(err, unix.EROFS):
		return "permission denied"
	default:
		return "write failed"
	}
}
