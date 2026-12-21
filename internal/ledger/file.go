// Package ledger is the host ledger (F73, research R8): per host, what was last deployed for each
// secret, kept beside render so a secret that may not change cannot change unnoticed. It never
// holds a value. The rules that judge a change against it are in rules.go.
package ledger

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/repopath"
	"github.com/StudlySpud/mintmark/internal/signers"
)

// DefaultPath is where the ledger lives on a host.
const DefaultPath = "/var/lib/mintmark/ledger.json"

// Version is the only ledger format version.
const Version = 1

// MaxSize bounds the file: a few hundred entries take a few hundred KiB.
const MaxSize = 8 << 20

// Entry kinds.
const (
	KindMinted = "minted" // a receipt or a minted-file seal; identity: name
	KindSealed = "sealed" // a hand-written file's seal; identity: path
)

// Entry statuses.
const (
	StatusPresent = "present" // in the repository at the last render
	StatusAbsent  = "absent"  // gone from the repository, still constraining
	StatusRetired = "retired" // a deletion approval was deployed: no longer constrains
)

// How the current content was accepted.
const (
	HowDeployed = "deployed" // new or unchanged
	HowApproval = "approval" // a signed approval
	HowByHand   = "by_hand"  // mintmark ledger accept
)

// Entry is what the host last deployed for one secret (contract ledger-format.md).
type Entry struct {
	Kind          string
	Name          string // minted only
	MintedFor     string // minted only
	Service       string // minted only
	Rotation      string // minted only
	Path          string
	ContentSHA256 string
	SignedAt      time.Time
	// NewestSignedAt is the newest signed_at ever deployed for this identity (high-water mark): a
	// value rolled away from cannot come back unasked, even after a newer one was rolled back.
	NewestSignedAt time.Time
	Status         string
	ChangedAt      time.Time
	How            string
}

// Identity is the entry's key: its name for a minted secret, its path for a sealed file.
func (e *Entry) Identity() string {
	if e.Kind == KindMinted {
		return e.Name
	}
	return e.Path
}

// Pending is an acceptance by hand (mintmark ledger accept) not yet used by a render.
type Pending struct {
	Identity   string
	FromSHA256 string // what the ledger held when it was accepted: it passes only that change
	ToSHA256   string
	AcceptedAt time.Time
}

// Ledger is the whole file.
type Ledger struct {
	Entries        []Entry
	AcceptedByHand []Pending
}

// Error is a ledger file that does not follow the format.
type Error struct{ Msg string }

func (e *Error) Error() string { return "the ledger " + e.Msg }

func bad(format string, a ...any) error { return &Error{Msg: fmt.Sprintf(format, a...)} }

const timeLayout = "2006-01-02T15:04:05Z"

var (
	hexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type jsonEntry struct {
	Kind          string `json:"kind"`
	Name          string `json:"name,omitempty"`
	MintedFor     string `json:"minted_for,omitempty"`
	Service       string `json:"service,omitempty"`
	Path          string `json:"path"`
	ContentSHA256 string `json:"content_sha256"`
	Rotation      string `json:"rotation,omitempty"`
	SignedAt      string `json:"signed_at"`
	NewestSigned  string `json:"newest_signed_at"`
	Status        string `json:"status"`
	ChangedAt     string `json:"changed_at"`
	How           string `json:"how"`
}

type jsonPending struct {
	Identity   string `json:"identity"`
	FromSHA256 string `json:"from_sha256"`
	ToSHA256   string `json:"to_sha256"`
	AcceptedAt string `json:"accepted_at"`
}

type jsonLedger struct {
	Version        *int          `json:"version"`
	Entries        []jsonEntry   `json:"entries"`
	AcceptedByHand []jsonPending `json:"accepted_by_hand"`
}

func parseTime(field, v string) (time.Time, error) {
	t, err := time.Parse(timeLayout, v)
	if err != nil || t.Format(timeLayout) != v {
		return time.Time{}, bad("has a %s that is not a UTC time like 2026-12-15T10:00:00Z", field)
	}
	return t, nil
}

// Parse reads a ledger strictly: unknown fields, a missing or bad value, a duplicate identity or
// entries out of order fail it.
func Parse(data []byte) (*Ledger, error) {
	if len(data) > MaxSize {
		return nil, bad("is larger than %d MiB", MaxSize>>20)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var j jsonLedger
	if err := dec.Decode(&j); err != nil {
		return nil, bad("is not the ledger's JSON: %v", errText(err))
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, bad("has data after its JSON object")
	}
	if j.Version == nil || *j.Version != Version {
		return nil, bad("is not version %d", Version)
	}
	if j.Entries == nil || j.AcceptedByHand == nil {
		return nil, bad("lacks entries or accepted_by_hand")
	}
	l := &Ledger{Entries: []Entry{}, AcceptedByHand: []Pending{}}
	seen := map[string]bool{}
	for i, je := range j.Entries {
		e, err := parseEntry(je)
		if err != nil {
			return nil, bad("entry %d: %v", i+1, strings.TrimPrefix(err.Error(), "the ledger "))
		}
		key := e.Kind + "\x00" + e.Identity()
		if seen[key] {
			return nil, bad("has two %s entries for %s", e.Kind, e.Identity())
		}
		seen[key] = true
		if i > 0 && compare(&l.Entries[i-1], &e) > 0 {
			return nil, bad("entries are not sorted by kind, then identity")
		}
		l.Entries = append(l.Entries, e)
	}
	for i, jp := range j.AcceptedByHand {
		at, err := parseTime("accepted_at", jp.AcceptedAt)
		if err != nil || repopath.Check(jp.Identity) != nil || !hexHash.MatchString(jp.FromSHA256) || !hexHash.MatchString(jp.ToSHA256) {
			return nil, bad("accepted_by_hand item %d is not an identity, a from_sha256, a to_sha256 and an accepted_at", i+1)
		}
		l.AcceptedByHand = append(l.AcceptedByHand, Pending{Identity: jp.Identity, FromSHA256: jp.FromSHA256, ToSHA256: jp.ToSHA256, AcceptedAt: at})
	}
	return l, nil
}

// errText keeps a JSON error's text short and free of the file's content.
func errText(err error) string {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("syntax error at byte %d", se.Offset)
	case errors.As(err, &te):
		return fmt.Sprintf("wrong type for %s", te.Field)
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return "unknown field " + strings.TrimPrefix(err.Error(), "json: unknown field ")
	}
	return "malformed"
}

func parseEntry(je jsonEntry) (Entry, error) {
	e := Entry{Kind: je.Kind, Name: je.Name, MintedFor: je.MintedFor, Service: je.Service, Rotation: je.Rotation,
		Path: je.Path, ContentSHA256: je.ContentSHA256, Status: je.Status, How: je.How}
	switch je.Kind {
	case KindMinted:
		if receipt.CheckName(je.Name) != nil || receipt.CheckHost(je.MintedFor) != nil || receipt.CheckService(je.Service) != nil ||
			(je.Rotation != receipt.RotationAllowed && je.Rotation != receipt.RotationForbidden) {
			return e, bad("is a minted entry without a valid name, minted_for, service and rotation")
		}
	case KindSealed:
		if je.Name != "" || je.MintedFor != "" || je.Service != "" || je.Rotation != "" {
			return e, bad("is a sealed entry with a minted entry's fields")
		}
	default:
		return e, bad("has kind %q, not minted or sealed", je.Kind)
	}
	if err := repopath.Check(je.Path); err != nil {
		return e, bad("has a path that is not a clean repository path: it %v", err)
	}
	if !hexHash.MatchString(je.ContentSHA256) {
		return e, bad("has a content_sha256 that is not 64 lowercase hex digits")
	}
	var err error
	if e.SignedAt, err = parseTime("signed_at", je.SignedAt); err != nil {
		return e, err
	}
	if e.NewestSignedAt, err = parseTime("newest_signed_at", je.NewestSigned); err != nil {
		return e, err
	}
	if e.NewestSignedAt.Before(e.SignedAt) {
		return e, bad("has a newest_signed_at before its signed_at")
	}
	if e.ChangedAt, err = parseTime("changed_at", je.ChangedAt); err != nil {
		return e, err
	}
	if !slices.Contains([]string{StatusPresent, StatusAbsent, StatusRetired}, je.Status) {
		return e, bad("has status %q", je.Status)
	}
	if !slices.Contains([]string{HowDeployed, HowApproval, HowByHand}, je.How) {
		return e, bad("has how %q", je.How)
	}
	return e, nil
}

func compare(a, b *Entry) int {
	if c := strings.Compare(a.Kind, b.Kind); c != 0 {
		return c
	}
	return strings.Compare(a.Identity(), b.Identity())
}

// Marshal writes the ledger in the file's format, entries sorted, ending with a newline.
func (l *Ledger) Marshal() []byte {
	es := slices.Clone(l.Entries)
	slices.SortFunc(es, func(a, b Entry) int { return compare(&a, &b) })
	j := jsonLedger{Version: new(int), Entries: []jsonEntry{}, AcceptedByHand: []jsonPending{}}
	*j.Version = Version
	for _, e := range es {
		j.Entries = append(j.Entries, jsonEntry{Kind: e.Kind, Name: e.Name, MintedFor: e.MintedFor, Service: e.Service,
			Path: e.Path, ContentSHA256: e.ContentSHA256, Rotation: e.Rotation, SignedAt: e.SignedAt.UTC().Format(timeLayout),
			NewestSigned: e.NewestSignedAt.UTC().Format(timeLayout), Status: e.Status, ChangedAt: e.ChangedAt.UTC().Format(timeLayout), How: e.How})
	}
	for _, p := range l.AcceptedByHand {
		j.AcceptedByHand = append(j.AcceptedByHand, jsonPending{Identity: p.Identity, FromSHA256: p.FromSHA256, ToSHA256: p.ToSHA256,
			AcceptedAt: p.AcceptedAt.UTC().Format(timeLayout)})
	}
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		panic(err) // only strings and an int
	}
	return append(b, '\n')
}

// ErrMissing is Load's error for a ledger that does not exist.
var ErrMissing = errors.New("no ledger")

// Load reads and parses the ledger at path: ErrMissing when there is none.
func Load(path string) (*Ledger, error) {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ErrMissing
	case err != nil:
		return nil, fmt.Errorf("cannot read the ledger %s: %v", path, err)
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("the ledger %s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the ledger %s: %v", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read the ledger %s: %v", path, err)
	}
	l, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return l, nil
}

// Write replaces the ledger at path atomically, mode 0600, once it has read back what it is about
// to write: a ledger no render could read would stop every later deploy on the host.
func Write(path string, l *Ledger) error {
	data := l.Marshal()
	if err := readsBack(l, data); err != nil {
		return err
	}
	return signers.WriteAtomic(path, data, 0o600)
}

// readsBack checks that Parse reads data, l's own bytes, as l.
func readsBack(l *Ledger, data []byte) error {
	if len(data) > MaxSize {
		return bad("would be larger than %d MiB, the most Mintmark reads back (%d entries)", MaxSize>>20, len(l.Entries))
	}
	// JSON replaces bytes that are not UTF-8, so a path is checked as it was given.
	for i := range l.Entries {
		if err := repopath.Check(l.Entries[i].Path); err != nil {
			return bad("cannot record the path %q: it %v", l.Entries[i].Path, err)
		}
	}
	for _, p := range l.AcceptedByHand {
		if err := repopath.Check(p.Identity); err != nil {
			return bad("cannot record the identity %q: it %v", p.Identity, err)
		}
	}
	got, err := Parse(data)
	if err != nil {
		return fmt.Errorf("the new ledger could not be read back: %v", err)
	}
	if !bytes.Equal(got.Marshal(), data) {
		return bad("would not read back as it was written")
	}
	return nil
}

// Minted returns the minted entry named name, or nil.
func (l *Ledger) Minted(name string) *Entry { return l.find(KindMinted, name) }

// Sealed returns the sealed entry for path, or nil.
func (l *Ledger) Sealed(path string) *Entry { return l.find(KindSealed, path) }

func (l *Ledger) find(kind, id string) *Entry {
	for i := range l.Entries {
		if l.Entries[i].Kind == kind && l.Entries[i].Identity() == id {
			return &l.Entries[i]
		}
	}
	return nil
}

// Put adds e, or replaces the entry with its kind and identity.
func (l *Ledger) Put(e Entry) {
	if old := l.find(e.Kind, e.Identity()); old != nil {
		*old = e
		return
	}
	l.Entries = append(l.Entries, e)
	slices.SortFunc(l.Entries, func(a, b Entry) int { return compare(&a, &b) })
}
