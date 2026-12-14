package serve

import (
	"bytes"
	"encoding/json"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/StudlySpud/mintmark/internal/config"
)

// Logger writes the minter's log: one JSON object per line on standard output, with ts, level
// and event first and the event's fields after, in the order given (contract
// mintmark-config.md, Logs). Callers pass only fields the contract names; none carries a request
// body, header value or generated value (N2).
type Logger struct {
	mu    sync.Mutex
	w     io.Writer
	level atomic.Int32 // a reload may change it while requests log (F30)
	now   func() time.Time
}

var levels = map[string]int{config.LevelDebug: 0, config.LevelInfo: 1, config.LevelWarn: 2, config.LevelError: 3}

// NewLogger logs to w at level and above.
func NewLogger(w io.Writer, level string) *Logger {
	l := &Logger{w: w, now: time.Now}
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

// Field is one key and value of a log line.
type Field struct {
	Key   string
	Value any
}

// F makes a Field.
func F(key string, value any) Field { return Field{key, value} }

// Log writes one line, if level is at or above the logger's.
func (l *Logger) Log(level, event string, fields ...Field) {
	if int32(levels[level]) < l.level.Load() {
		return
	}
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
	write("ts", l.now().UTC().Format(time.RFC3339Nano))
	write("level", level)
	write("event", event)
	for _, f := range fields {
		write(f.Key, f.Value)
	}
	b.WriteString("}\n")
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.Write(b.Bytes())
}

// Info logs at info level.
func (l *Logger) Info(event string, fields ...Field) { l.Log(config.LevelInfo, event, fields...) }

// Warn logs at warn level.
func (l *Logger) Warn(event string, fields ...Field) { l.Log(config.LevelWarn, event, fields...) }
