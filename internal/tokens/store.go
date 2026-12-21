package tokens

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/StudlySpud/mintmark/internal/runbook"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/StudlySpud/mintmark/internal/signers"
)

// Files in the data directory (contract mintmark-config.md).
const (
	StoreFile = "tokens.json"
	LockFile  = "tokens.lock"
	UsageFile = "token-usage.json"
)

// Bounds (data-model.md Token).
const (
	MaxHosts     = 256
	maxStoreSize = 8 << 20
	maxUsageSize = 4 << 20
	version      = 1
)

var (
	// NameGrammar is a token name's form (data-model.md Token.name).
	NameGrammar = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// HostGrammar is a host name's form, as the policy's (section 5.2).
	HostGrammar = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Token is one entry of tokens.json (data-model.md Token.id, Token.name, Token.sha256,
// Token.hosts, Token.expires, Token.revoked). It never holds the token itself (F21).
type Token struct {
	ID      string
	Name    string
	SHA256  string
	Hosts   []string
	Created time.Time
	Expires *time.Time // nil: never
	Revoked *time.Time // nil: not revoked
}

// Statuses of a token (data-model.md Token states).
const (
	Active  = "active"
	Expired = "expired"
	Revoked = "revoked"
)

// Status is the token's state at now. Revoked wins over expired: both are final.
func (t *Token) Status(now time.Time) string {
	switch {
	case t.Revoked != nil:
		return Revoked
	case t.Expires != nil && !now.Before(*t.Expires):
		return Expired
	}
	return Active
}

// Store is tokens.json: every token ever created, oldest first.
type Store struct {
	Tokens []Token
}

// ByID returns the token with the id, or nil.
func (s *Store) ByID(id string) *Token {
	for i := range s.Tokens {
		if s.Tokens[i].ID == id {
			return &s.Tokens[i]
		}
	}
	return nil
}

// Current returns the token holding the name, the one not revoked, or nil. A name is held by
// at most one token that is not revoked; once that token is revoked, the name can be issued
// again, and the token id tells the two apart in receipts and logs (F19).
func (s *Store) Current(name string) *Token {
	for i := range s.Tokens {
		if s.Tokens[i].Name == name && s.Tokens[i].Revoked == nil {
			return &s.Tokens[i]
		}
	}
	return nil
}

// Time is a store time: RFC 3339, UTC, whole seconds.
func Time(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func formatTimePtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := formatTime(*t)
	return &s
}

// parseTime accepts exactly the form formatTime writes.
func parseTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || formatTime(t) != s {
		return time.Time{}, false
	}
	return t, true
}

// wireToken is a token as tokens.json holds it.
type wireToken struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	SHA256  string   `json:"sha256"`
	Hosts   []string `json:"hosts"`
	Created string   `json:"created"`
	Expires *string  `json:"expires"`
	Revoked *string  `json:"revoked"`
}

var tokenKeys = []string{"created", "expires", "hosts", "id", "name", "revoked", "sha256"}

// Marshal is the store as tokens.json writes it, one token per line.
func (s *Store) Marshal() []byte {
	var b bytes.Buffer
	b.WriteString(`{"version":1,"tokens":[`)
	for i, t := range s.Tokens {
		if i > 0 {
			b.WriteByte(',')
		}
		w := wireToken{t.ID, t.Name, t.SHA256, t.Hosts, formatTime(t.Created), formatTimePtr(t.Expires), formatTimePtr(t.Revoked)}
		line, _ := json.Marshal(w)
		b.WriteString("\n ")
		b.Write(line)
	}
	b.WriteString("]}\n")
	return b.Bytes()
}

// Parse reads tokens.json strictly: exactly its fields at every level, no duplicate key at any
// depth, every value in bounds, ids unique, and each name held by at most one token not
// revoked. An error names the place and the rule, never a value from the file.
func Parse(data []byte) (*Store, error) {
	if err := noDuplicateKeys(data); err != nil {
		return nil, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, errors.New("not one JSON object")
	}
	if err := exactKeys(top, "", "tokens", "version"); err != nil {
		return nil, err
	}
	if v, err := versionOf(top["version"]); err != nil {
		return nil, err
	} else if v != version {
		return nil, fmt.Errorf("version: must be %d", version)
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(top["tokens"], &raws); err != nil || raws == nil {
		return nil, errors.New("tokens: must be an array")
	}
	s := &Store{Tokens: make([]Token, 0, len(raws))}
	ids, held := map[string]bool{}, map[string]bool{}
	for i, raw := range raws {
		at := fmt.Sprintf("tokens[%d]", i)
		t, err := parseToken(raw, at)
		if err != nil {
			return nil, err
		}
		if ids[t.ID] {
			return nil, fmt.Errorf("%s.id: duplicate id", at)
		}
		if t.Revoked == nil {
			if held[t.Name] {
				return nil, fmt.Errorf("%s.name: a second token not revoked has this name", at)
			}
			held[t.Name] = true
		}
		ids[t.ID] = true
		s.Tokens = append(s.Tokens, t)
	}
	return s, nil
}

func parseToken(raw json.RawMessage, at string) (Token, error) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil || keys == nil {
		return Token{}, fmt.Errorf("%s: must be an object", at)
	}
	if err := exactKeys(keys, at, tokenKeys...); err != nil {
		return Token{}, err
	}
	var w wireToken
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return Token{}, fmt.Errorf("%s: a field has the wrong type", at)
	}
	t := Token{ID: w.ID, Name: w.Name, SHA256: w.SHA256, Hosts: w.Hosts}
	switch {
	case !ValidID(w.ID):
		return Token{}, fmt.Errorf("%s.id: must match ^tok_[A-Za-z0-9]{22}$", at)
	case !NameGrammar.MatchString(w.Name):
		return Token{}, fmt.Errorf("%s.name: must match %s", at, NameGrammar)
	case !sha256Hex.MatchString(w.SHA256):
		return Token{}, fmt.Errorf("%s.sha256: must be 64 lowercase hex characters", at)
	}
	if err := CheckHosts(w.Hosts); err != nil {
		return Token{}, fmt.Errorf("%s.hosts: %v", at, err)
	}
	var ok bool
	if t.Created, ok = parseTime(w.Created); !ok {
		return Token{}, fmt.Errorf("%s.created: must be an RFC 3339 UTC time in whole seconds", at)
	}
	for _, f := range []struct {
		name string
		in   *string
		out  **time.Time
	}{{"expires", w.Expires, &t.Expires}, {"revoked", w.Revoked, &t.Revoked}} {
		if f.in == nil {
			continue
		}
		v, ok := parseTime(*f.in)
		if !ok {
			return Token{}, fmt.Errorf("%s.%s: must be null or an RFC 3339 UTC time in whole seconds", at, f.name)
		}
		*f.out = &v
	}
	if t.Expires != nil && !t.Expires.After(t.Created) {
		return Token{}, fmt.Errorf("%s.expires: must be after created", at)
	}
	return t, nil
}

// CheckHosts applies the rules for a token's hosts: 1 to 256 host names, no duplicates.
func CheckHosts(hosts []string) error {
	if len(hosts) < 1 || len(hosts) > MaxHosts {
		return fmt.Errorf("must name 1 to %d hosts", MaxHosts)
	}
	seen := map[string]bool{}
	for i, h := range hosts {
		if !HostGrammar.MatchString(h) {
			return fmt.Errorf("host %d must match %s", i+1, HostGrammar)
		}
		if seen[h] {
			return fmt.Errorf("host %d is a duplicate", i+1)
		}
		seen[h] = true
	}
	return nil
}

func versionOf(raw json.RawMessage) (int, error) {
	var v int
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, errors.New("version: must be a whole number")
	}
	return v, nil
}

// exactKeys checks that m has exactly the keys named.
func exactKeys(m map[string]json.RawMessage, at string, keys ...string) error {
	where, prefix := "", ""
	if at != "" {
		where, prefix = at+": ", at+"."
	}
	for k := range m {
		if !slices.Contains(keys, k) {
			return fmt.Errorf("%sunknown field", where)
		}
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return fmt.Errorf("%s%s: missing", prefix, k)
		}
	}
	return nil
}

// noDuplicateKeys walks the JSON once and fails on a duplicate key in any object, at any depth,
// or on anything after the one value.
func noDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		obj    bool
		keys   map[string]bool
		expKey bool
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if len(stack) != 0 {
				return errors.New("not valid JSON")
			}
			return nil
		}
		if err != nil {
			return errors.New("not valid JSON")
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.obj && top.expKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				if len(stack) == 0 && dec.More() {
					return errors.New("data after the JSON value")
				}
				continue
			}
			k := tok.(string)
			if top.keys[k] {
				return errors.New("duplicate key")
			}
			top.keys[k] = true
			top.expKey = false
			continue
		}
		if top != nil && top.obj {
			top.expKey = true
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{obj: true, keys: map[string]bool{}, expKey: true})
		case json.Delim('['):
			stack = append(stack, &frame{})
		case json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		if len(stack) == 0 && dec.More() {
			return errors.New("data after the JSON value")
		}
	}
}

// ErrUnreadable wraps every failure to read a store file: the file is then never rewritten.
type ErrUnreadable struct {
	Path   string
	Reason string
}

func (e *ErrUnreadable) Error() string {
	return fmt.Sprintf("%s cannot be used (%s). It is never rewritten while it cannot be read: see %s", e.Path, e.Reason, runbook.Ref(runbook.RecoveringTokenStore))
}

// readFile reads a store file, nil when it does not exist.
func readFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, &ErrUnreadable{path, err.Error()}
	}
	defer f.Close()
	// Whoever can write the store can add a token of their own (Phase 5 review L2).
	if fi, err := f.Stat(); err != nil {
		return nil, &ErrUnreadable{path, err.Error()}
	} else if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return nil, &ErrUnreadable{path, fmt.Sprintf("writable by group or others (mode %04o): chmod 600 %s", perm, path)}
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, &ErrUnreadable{path, err.Error()}
	}
	if int64(len(data)) > max {
		return nil, &ErrUnreadable{path, "too large"}
	}
	return data, nil
}

// Read reads dir's tokens.json; a missing file is an empty store.
func Read(dir string) (*Store, error) {
	path := filepath.Join(dir, StoreFile)
	data, err := readFile(path, maxStoreSize)
	if err != nil || data == nil {
		return &Store{}, err
	}
	s, err := Parse(data)
	if err != nil {
		return nil, &ErrUnreadable{path, err.Error()}
	}
	return s, nil
}

// Lock takes the exclusive lock every writer of dir's token files holds (research R3), waiting
// for it, and returns its release.
func Lock(dir string) (func(), error) {
	p := filepath.Join(dir, LockFile)
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s: %v", p, err)
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("cannot lock %s: %v", p, err)
	}
	return func() { f.Close() }, nil
}

// Update changes dir's tokens.json under the lock: read, change, write atomically, mode 0600.
// A store that cannot be read is never rewritten. When change returns an error, nothing is
// written.
func Update(dir string, change func(*Store) error) error {
	unlock, err := Lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	s, err := Read(dir)
	if err != nil {
		return err
	}
	if err := change(s); err != nil {
		return err
	}
	return replace(filepath.Join(dir, StoreFile), s.Marshal(), maxStoreSize, func(b []byte) error { _, err := Parse(b); return err })
}

// Usage is token-usage.json: the last time each token id authenticated (data-model.md
// Token.last_used).
type Usage map[string]time.Time

// ReadUsage reads dir's token-usage.json strictly; a missing file is no usage.
func ReadUsage(dir string) (Usage, error) {
	path := filepath.Join(dir, UsageFile)
	data, err := readFile(path, maxUsageSize)
	if err != nil || data == nil {
		return Usage{}, err
	}
	u, err := parseUsage(data)
	if err != nil {
		return nil, &ErrUnreadable{path, err.Error()}
	}
	return u, nil
}

func parseUsage(data []byte) (Usage, error) {
	if err := noDuplicateKeys(data); err != nil {
		return nil, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, errors.New("not one JSON object")
	}
	if err := exactKeys(top, "", "last_used", "version"); err != nil {
		return nil, err
	}
	if v, err := versionOf(top["version"]); err != nil {
		return nil, err
	} else if v != version {
		return nil, fmt.Errorf("version: must be %d", version)
	}
	var m map[string]string
	if err := json.Unmarshal(top["last_used"], &m); err != nil || m == nil {
		return nil, errors.New("last_used: must be an object of times")
	}
	u := Usage{}
	for id, ts := range m {
		if !ValidID(id) {
			return nil, errors.New("last_used: a key is not a token id")
		}
		t, ok := parseTime(ts)
		if !ok {
			return nil, errors.New("last_used: a value is not an RFC 3339 UTC time in whole seconds")
		}
		u[id] = t
	}
	return u, nil
}

func (u Usage) marshal() []byte {
	ids := make([]string, 0, len(u))
	for id := range u {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b bytes.Buffer
	b.WriteString(`{"version":1,"last_used":{`)
	for i, id := range ids {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "\n %q:%q", id, formatTime(u[id]))
	}
	b.WriteString("}}\n")
	return b.Bytes()
}

// RecordUsage merges seen into dir's token-usage.json under the lock, keeping the later time
// for each id. An unreadable usage file is never rewritten.
func RecordUsage(dir string, seen Usage) error {
	unlock, err := Lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	u, err := ReadUsage(dir)
	if err != nil {
		return err
	}
	for id, t := range seen {
		t = Time(t)
		if t.After(u[id]) {
			u[id] = t
		}
	}
	return replace(filepath.Join(dir, UsageFile), u.marshal(), maxUsageSize, func(b []byte) error { _, err := parseUsage(b); return err })
}

// replace writes data to path atomically, mode 0600, once it is known to be readable again: at most
// max bytes, and accepted by parse.
func replace(path string, data []byte, max int, parse func([]byte) error) error {
	if len(data) > max {
		return fmt.Errorf("%s would be larger than %d MiB, the most Mintmark reads back; it was not changed", path, max>>20)
	}
	if err := parse(data); err != nil {
		return fmt.Errorf("%s would not read back (%v); it was not changed", path, err)
	}
	return signers.WriteAtomic(path, data, 0o600)
}

// Cache is the minter's view of tokens.json: reread whenever the file's size, modification
// time, mode or inode changed since the last read, checked with one stat per call, so a revocation
// applies to the very next request (F24, research R3).
type Cache struct {
	dir string

	mu    sync.Mutex
	key   fileKey
	have  bool
	store *Store
	err   error
}

type fileKey struct {
	exists bool
	size   int64
	mtime  int64
	ino    uint64
	mode   fs.FileMode // so a chmod alone is seen too
}

// NewCache watches dir's tokens.json.
func NewCache(dir string) *Cache { return &Cache{dir: dir} }

// Get returns the current store, or the error that makes it unreadable. A failed read is
// retried on every call, so a store made readable again is used at once.
func (c *Cache) Get() (*Store, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key, err := statKey(filepath.Join(c.dir, StoreFile))
	if err != nil {
		c.have, c.store, c.err = false, nil, err
		return nil, err
	}
	if c.have && c.err == nil && key == c.key {
		return c.store, nil
	}
	c.store, c.err = Read(c.dir)
	c.key, c.have = key, true
	return c.store, c.err
}

func statKey(path string) (fileKey, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return fileKey{}, nil
	}
	if err != nil {
		return fileKey{}, &ErrUnreadable{path, err.Error()}
	}
	k := fileKey{exists: true, size: fi.Size(), mtime: fi.ModTime().UnixNano(), mode: fi.Mode()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		k.ino = uint64(st.Ino)
	}
	return k, nil
}
