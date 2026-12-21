package tokens

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// tokJSON is one tokens.json entry with fields replaced by over ("" deletes a field).
func tokJSON(over map[string]string) string {
	f := map[string]string{
		"id": `"tok_AAAAAAAAAAAAAAAAAAAAAA"`, "name": `"agent-cloud"`, "sha256": `"` + hashA + `"`, "hosts": `["app-host-01"]`,
		"created": `"2026-12-14T01:40:00Z"`, "expires": `"2027-12-14T01:40:00Z"`, "revoked": `null`,
	}
	for k, v := range over {
		f[k] = v
	}
	var parts []string
	for _, k := range []string{"id", "name", "sha256", "hosts", "created", "expires", "revoked", "extra"} {
		if v, ok := f[k]; ok && v != "" {
			parts = append(parts, fmt.Sprintf("%q:%s", k, v))
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func storeJSON(tokens ...string) string {
	return `{"version":1,"tokens":[` + strings.Join(tokens, ",") + `]}`
}

func TestStore_ParseValid(t *testing.T) {
	s, err := Parse([]byte(storeJSON(tokJSON(nil), tokJSON(map[string]string{
		"id": `"tok_BBBBBBBBBBBBBBBBBBBBBB"`, "name": `"agent-two"`, "sha256": `"` + hashB + `"`, "expires": `null`, "revoked": `"2026-12-15T00:00:00Z"`,
	}))))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Tokens) != 2 || s.Tokens[1].Expires != nil || s.Tokens[1].Revoked == nil {
		t.Fatalf("parsed %+v", s.Tokens)
	}
	now := time.Date(2026, 12, 14, 2, 0, 0, 0, time.UTC)
	if st := s.Tokens[0].Status(now); st != Active {
		t.Errorf("status = %s, want active", st)
	}
	if st := s.Tokens[0].Status(now.AddDate(2, 0, 0)); st != Expired {
		t.Errorf("status after expiry = %s, want expired", st)
	}
	if st := s.Tokens[1].Status(now); st != Revoked {
		t.Errorf("status = %s, want revoked", st)
	}
	again, err := Parse(s.Marshal())
	if err != nil || len(again.Tokens) != 2 || again.Tokens[0].Name != "agent-cloud" {
		t.Fatalf("Marshal does not read back: %v", err)
	}
}

// TestStore_ParseStrict: data-model.md Token.id, Token.name, Token.sha256, Token.hosts,
// Token.expires, Token.revoked are checked, and the file's shape is exact. No error repeats a
// value from the file.
func TestStore_ParseStrict(t *testing.T) {
	for _, c := range []struct{ name, data, want string }{
		{"not JSON", `{"version":1,`, "not valid JSON"},
		{"trailing data", storeJSON() + `{}`, "data after"},
		{"unknown top field", `{"version":1,"tokens":[],"x":1}`, "unknown field"},
		{"missing tokens", `{"version":1}`, "tokens: missing"},
		{"version 2", `{"version":2,"tokens":[]}`, "version: must be 1"},
		{"duplicate top key", `{"version":1,"version":1,"tokens":[]}`, "duplicate key"},
		{"duplicate token key", storeJSON(strings.Replace(tokJSON(nil), `{`, `{"name":"x-y",`, 1)), "duplicate key"},
		{"unknown token field", storeJSON(tokJSON(map[string]string{"extra": `1`})), "tokens[0]: unknown field"},
		{"missing revoked", storeJSON(tokJSON(map[string]string{"revoked": ""})), "tokens[0].revoked: missing"},
		{"bad id", storeJSON(tokJSON(map[string]string{"id": `"tok_AAAAAAAAAAAAAAAAAAAAA!"`})), "tokens[0].id"},
		{"bad name", storeJSON(tokJSON(map[string]string{"name": `"Agent"`})), "tokens[0].name"},
		{"bad hash", storeJSON(tokJSON(map[string]string{"sha256": `"` + strings.ToUpper(hashA) + `"`})), "tokens[0].sha256"},
		{"no hosts", storeJSON(tokJSON(map[string]string{"hosts": `[]`})), "tokens[0].hosts"},
		{"null hosts", storeJSON(tokJSON(map[string]string{"hosts": `null`})), "tokens[0].hosts"},
		{"duplicate host", storeJSON(tokJSON(map[string]string{"hosts": `["a","a"]`})), "duplicate"},
		{"bad host", storeJSON(tokJSON(map[string]string{"hosts": `["App"]`})), "tokens[0].hosts"},
		{"wrong type", storeJSON(tokJSON(map[string]string{"hosts": `"app"`})), "wrong type"},
		{"created not UTC", storeJSON(tokJSON(map[string]string{"created": `"2026-12-14T01:40:00+01:00"`})), "tokens[0].created"},
		{"created fractional", storeJSON(tokJSON(map[string]string{"created": `"2026-12-14T01:40:00.5Z"`})), "tokens[0].created"},
		{"expires bad", storeJSON(tokJSON(map[string]string{"expires": `"tomorrow"`})), "tokens[0].expires"},
		{"expires before created", storeJSON(tokJSON(map[string]string{"expires": `"2026-12-14T01:40:00Z"`})), "after created"},
		{"revoked bad", storeJSON(tokJSON(map[string]string{"revoked": `1`})), "wrong type"},
		{"duplicate id", storeJSON(tokJSON(nil), tokJSON(map[string]string{"name": `"other"`})), "tokens[1].id: duplicate id"},
		{"name held twice", storeJSON(tokJSON(nil), tokJSON(map[string]string{"id": `"tok_BBBBBBBBBBBBBBBBBBBBBB"`})), "tokens[1].name: a second token not revoked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.data))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not say %q", err, c.want)
			}
			for _, v := range []string{hashA, "agent-cloud", "Agent", "tomorrow"} {
				if strings.Contains(err.Error(), v) {
					t.Errorf("error repeats a value from the file: %q", err)
				}
			}
		})
	}
}

// TestStore_NameReusedAfterRevocation: a revoked token frees its name (F19 as revised); the
// store tells the tokens apart by id.
func TestStore_NameReusedAfterRevocation(t *testing.T) {
	s, err := Parse([]byte(storeJSON(
		tokJSON(map[string]string{"revoked": `"2026-12-15T00:00:00Z"`}),
		tokJSON(map[string]string{"id": `"tok_BBBBBBBBBBBBBBBBBBBBBB"`, "sha256": `"` + hashB + `"`}),
	)))
	if err != nil {
		t.Fatalf("a name reused after revocation was refused: %v", err)
	}
	if c := s.Current("agent-cloud"); c == nil || c.ID != "tok_BBBBBBBBBBBBBBBBBBBBBB" {
		t.Fatalf("Current = %+v, want the token not revoked", c)
	}
}

func TestStore_UpdateAtomic0600(t *testing.T) {
	dir := t.TempDir()
	err := Update(dir, func(s *Store) error {
		s.Tokens = append(s.Tokens, Token{ID: "tok_AAAAAAAAAAAAAAAAAAAAAA", Name: "a", SHA256: hashA, Hosts: []string{"h"}, Created: Time(time.Now())})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, StoreFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("tokens.json mode %04o, want 0600", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Name() != StoreFile && e.Name() != LockFile {
			t.Errorf("left behind: %s", e.Name())
		}
	}
	// A change that fails writes nothing.
	before, _ := os.ReadFile(filepath.Join(dir, StoreFile))
	errStop := errors.New("stop")
	if err := Update(dir, func(s *Store) error { s.Tokens = nil; return errStop }); !errors.Is(err, errStop) {
		t.Fatalf("Update = %v, want the change's error", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, StoreFile))
	if string(before) != string(after) {
		t.Fatal("a failed change was written")
	}
}

// TestStore_BrokenNeverRewritten: a store that cannot be read is refused, and left as it was.
func TestStore_BrokenNeverRewritten(t *testing.T) {
	for _, file := range []string{StoreFile, UsageFile} {
		t.Run(file, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, file)
			broken := []byte(`{"version":1,"tokens":[` + "\n")
			if err := os.WriteFile(path, broken, 0o600); err != nil {
				t.Fatal(err)
			}
			var err error
			if file == StoreFile {
				err = Update(dir, func(s *Store) error { return nil })
			} else {
				err = RecordUsage(dir, Usage{"tok_AAAAAAAAAAAAAAAAAAAAAA": time.Now()})
			}
			var u *ErrUnreadable
			if !errors.As(err, &u) {
				t.Fatalf("got %v, want the file reported unreadable", err)
			}
			if got, _ := os.ReadFile(path); string(got) != string(broken) {
				t.Fatal("an unreadable file was rewritten")
			}
		})
	}
}

// TestStore_ConcurrentUpdates: writers in parallel, each under the lock, lose nothing.
func TestStore_ConcurrentUpdates(t *testing.T) {
	dir := t.TempDir()
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- Update(dir, func(s *Store) error {
				s.Tokens = append(s.Tokens, Token{ID: fmt.Sprintf("tok_A%021d", i), Name: fmt.Sprintf("t-%d", i), SHA256: hashA,
					Hosts: []string{"h"}, Created: Time(time.Now())})
				time.Sleep(time.Millisecond)
				return nil
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	s, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Tokens) != n {
		t.Fatalf("%d tokens after %d concurrent creates: writes were lost", len(s.Tokens), n)
	}
}

func TestUsage_MergeAndStrict(t *testing.T) {
	dir := t.TempDir()
	t1 := time.Date(2026, 12, 14, 2, 0, 0, 0, time.UTC)
	if err := RecordUsage(dir, Usage{"tok_AAAAAAAAAAAAAAAAAAAAAA": t1, "tok_BBBBBBBBBBBBBBBBBBBBBB": t1}); err != nil {
		t.Fatal(err)
	}
	if err := RecordUsage(dir, Usage{"tok_AAAAAAAAAAAAAAAAAAAAAA": t1.Add(time.Hour), "tok_BBBBBBBBBBBBBBBBBBBBBB": t1.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	u, err := ReadUsage(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !u["tok_AAAAAAAAAAAAAAAAAAAAAA"].Equal(t1.Add(time.Hour)) || !u["tok_BBBBBBBBBBBBBBBBBBBBBB"].Equal(t1) {
		t.Fatalf("usage %v: each id must keep its latest time", u)
	}
	fi, _ := os.Stat(filepath.Join(dir, UsageFile))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("token-usage.json mode %04o, want 0600", fi.Mode().Perm())
	}
	for _, bad := range []string{
		`{"version":1,"last_used":{},"x":1}`,
		`{"version":1,"last_used":{"tok_AAAAAAAAAAAAAAAAAAAAAA":"2026-12-14T02:00:00Z","tok_AAAAAAAAAAAAAAAAAAAAAA":"2026-12-14T02:00:00Z"}}`,
		`{"version":1,"last_used":{"nope":"2026-12-14T02:00:00Z"}}`,
		`{"version":1,"last_used":{"tok_AAAAAAAAAAAAAAAAAAAAAA":"yesterday"}}`,
		`{"version":1,"last_used":null}`,
		`{"version":2,"last_used":{}}`,
	} {
		if _, err := parseUsage([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// TestCache_RereadsOnChange: the minter's view follows every write, and recovers from a broken
// file as soon as it is fixed.
func TestCache_RereadsOnChange(t *testing.T) {
	dir := t.TempDir()
	c := NewCache(dir)
	s, err := c.Get()
	if err != nil || len(s.Tokens) != 0 {
		t.Fatalf("no file: %v, %v; want an empty store", s, err)
	}
	add := func(id, name string) {
		t.Helper()
		if err := Update(dir, func(s *Store) error {
			s.Tokens = append(s.Tokens, Token{ID: id, Name: name, SHA256: hashA, Hosts: []string{"h"}, Created: Time(time.Now())})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	add("tok_AAAAAAAAAAAAAAAAAAAAAA", "a")
	if s, err = c.Get(); err != nil || len(s.Tokens) != 1 {
		t.Fatalf("after a create: %v; want 1 token", err)
	}
	add("tok_BBBBBBBBBBBBBBBBBBBBBB", "b")
	if s, err = c.Get(); err != nil || len(s.Tokens) != 2 {
		t.Fatalf("after a second create: %v; want 2 tokens", err)
	}
	path := filepath.Join(dir, StoreFile)
	good, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Get(); err == nil {
		t.Fatal("a broken store was served from the cache")
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err = c.Get(); err != nil || len(s.Tokens) != 2 {
		t.Fatalf("after the store was fixed: %v; want it read again", err)
	}
}

// TestStore_FR016_TooLarge: a store or usage record that could not be read again is not written.
func TestStore_FR016_TooLarge(t *testing.T) {
	dir := t.TempDir()
	id := func(i int) string { return fmt.Sprintf("tok_%022d", i) }
	hosts := make([]string, 60)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("app-host-%02d-%s", i, strings.Repeat("a", 40))
	}
	add := func(from, n int) error {
		return Update(dir, func(s *Store) error {
			for i := from; i < from+n; i++ {
				sum := sha256.Sum256([]byte(id(i)))
				s.Tokens = append(s.Tokens, Token{ID: id(i), Name: fmt.Sprintf("t%d", i), SHA256: hex.EncodeToString(sum[:]), Hosts: hosts, Created: Time(time.Now())})
			}
			return nil
		})
	}
	if err := add(0, 1); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, StoreFile))
	if err := add(1, 3000); err == nil || !strings.Contains(err.Error(), "larger than 8 MiB") {
		t.Errorf("Update: %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, StoreFile)); string(after) != string(before) {
		t.Error("the store changed")
	}
	if s, err := Read(dir); err != nil || len(s.Tokens) != 1 {
		t.Errorf("the store cannot be read: %v", err)
	}

	at := time.Date(2026, 12, 14, 2, 0, 0, 0, time.UTC)
	if err := RecordUsage(dir, Usage{id(0): at}); err != nil {
		t.Fatal(err)
	}
	seen := Usage{}
	for i := range 85000 {
		seen[id(i)] = at.Add(time.Hour)
	}
	if err := RecordUsage(dir, seen); err == nil || !strings.Contains(err.Error(), "larger than 4 MiB") {
		t.Errorf("RecordUsage: %v", err)
	}
	if u, err := ReadUsage(dir); err != nil || len(u) != 1 || !u[id(0)].Equal(at) {
		t.Errorf("the usage record changed or cannot be read: %d, %v", len(u), err)
	}
	if err := RecordUsage(dir, Usage{"not an id": at}); err == nil {
		t.Error("RecordUsage wrote an id it cannot read back")
	}
	if _, err := ReadUsage(dir); err != nil {
		t.Errorf("the usage record cannot be read: %v", err)
	}
}
