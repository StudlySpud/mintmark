// Package render is the host's deploy step (F71, F73; contract render.md): verify the secret
// files under a folder with the pinned keys, check them against the host ledger, decrypt them
// with sops and write one .env. It holds plaintext only in memory and in the .env (mode 0600),
// and never records a value (invariant 3).
package render

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/StudlySpud/mintmark/internal/runbook"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/envsafe"
	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/ledger"
	"github.com/StudlySpud/mintmark/internal/repopath"
	"github.com/StudlySpud/mintmark/internal/sopsrun"
	"github.com/StudlySpud/mintmark/internal/verify"
)

// Exit statuses (contract render.md).
const (
	ExitOK        = 0
	ExitRefused   = 1
	ExitCannotRun = 2
)

// Default and largest lock wait.
const (
	DefaultLockTimeout = 60 * time.Second
	MaxLockTimeout     = 10 * time.Minute
)

// Options are one render's inputs. Paths in Dir and Include are relative to Repo.
type Options struct {
	Repo            string // the top of the Git checkout, absolute
	Dir             string // the folder rendered, relative to Repo ("." for all of it)
	Out             string // the .env written
	Service         string
	Include         []string
	AllowedSigners  string
	OperatorSigners string
	Ledger          string
	LockTimeout     time.Duration
	InitLedger      bool
	Now             func() time.Time // nil: time.Now
	// Scope is the render's --dir, --service and --include as the operator gave them, so the
	// break-glass hint is a command that runs from the same folder (final M6 review L1).
	Scope string
}

// File is one secret file rendered.
type File struct {
	Path      string   `json:"path"`
	Variables []string `json:"variables"`
	Status    string   `json:"status"` // new, unchanged, rotated, moved
}

// Dropped is an acceptance by hand that a render covering its secret found no use for: the
// content it accepted is not what the repository holds, so it is removed (#40).
type Dropped struct {
	Identity   string `json:"identity"`
	AcceptedAt string `json:"accepted_at"` // RFC 3339, UTC
}

// Failure is why a render stopped.
type Failure struct {
	Check  string `json:"check"`
	Path   string `json:"path"`
	Detail string `json:"detail"`
	Hint   string `json:"hint"`
}

// Result is a render's outcome.
type Result struct {
	Result  string   `json:"result"` // rendered, refused or error
	Out     string   `json:"out"`
	Files   []File   `json:"files"`
	Retired []string `json:"retired"`
	// Dropped are the acceptances by hand this render removed unused (#40).
	Dropped []Dropped `json:"dropped_acceptances"`
	Failure *Failure  `json:"failure"`
	Notes   []string  `json:"notes"`
	// LedgerSaved is whether this run saved the ledger: true for a render that failed only when
	// the .env could not be written.
	LedgerSaved bool      `json:"ledger_saved"`
	Variables   int       `json:"-"`
	Code        int       `json:"-"`
	Absent      []string  `json:"-"` // ledger identities newly marked absent
	at          time.Time // this run's time
}

func (r *Result) fail(code int, check, p, hint, format string, a ...any) *Result {
	r.Code = code
	r.Result = "refused"
	if code == ExitCannotRun {
		r.Result = "error"
	}
	r.Failure = &Failure{Check: check, Path: p, Detail: fmt.Sprintf(format, a...), Hint: hint}
	// Nothing was saved, so nothing was dropped, retired or marked absent (phase 4 review L2).
	r.Files, r.Retired, r.Dropped, r.Absent = []File{}, []string{}, []Dropped{}, nil
	return r
}

// Render runs the steps of contract render.md. Nothing is written before the last step, so a failure
// in any other leaves the previous .env and ledger as they were. The last saves the ledger, then
// writes the .env: when only the second fails, Result.LedgerSaved is true.
func Render(ctx context.Context, o Options) *Result {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	r := &Result{Result: "rendered", Out: o.Out, Files: []File{}, Retired: []string{}, Dropped: []Dropped{}, Notes: []string{}, at: now().UTC().Truncate(time.Second)}
	if err := checkOut(o.Out); err != nil {
		return r.fail(ExitCannotRun, "out", o.Out, "", "%v", err)
	}
	if f := checkOutIgnored(o.Repo, o.Out); f != nil {
		r.Failure, r.Code, r.Result = f, ExitCannotRun, "error"
		return r
	}
	if f := ledgerFolder(o); f != nil {
		r.Failure, r.Code, r.Result = f, ExitCannotRun, "error"
		return r
	}
	timeout := o.LockTimeout
	if timeout == 0 {
		timeout = DefaultLockTimeout
	}
	// 1. The lock.
	lock, err := ledger.TakeLock(o.Ledger, timeout)
	if err != nil {
		return r.fail(ExitCannotRun, "lock", o.Ledger+ledger.LockSuffix, "", "%v", err)
	}
	defer lock.Unlock()

	// 2. The ledger.
	l, err := ledger.Load(o.Ledger)
	switch {
	case errors.Is(err, ledger.ErrMissing) && !o.InitLedger:
		return r.fail(ExitCannotRun, "ledger", o.Ledger, "on a new or rebuilt host run once with --init-ledger; otherwise restore the ledger from backup. "+runbook.See(runbook.RebuildingAHost),
			"no ledger at %s", o.Ledger)
	case errors.Is(err, ledger.ErrMissing):
		l = &ledger.Ledger{Entries: []ledger.Entry{}, AcceptedByHand: []ledger.Pending{}}
		r.Notes = append(r.Notes, "no ledger yet: starting one at "+o.Ledger+" (--init-ledger)")
	case err != nil:
		return r.fail(ExitCannotRun, "ledger", o.Ledger, "restore the ledger from backup, or fix it by hand", "%v", err)
	case o.InitLedger:
		r.Notes = append(r.Notes, "--init-ledger ignored: the ledger "+o.Ledger+" exists")
	}

	// 3. Verify, with the pinned keys only.
	v := verify.Run(verify.Options{Repo: o.Repo, Paths: []string{o.Dir}, AllowedSigners: o.AllowedSigners,
		OperatorSigners: o.OperatorSigners, Host: true})
	switch v.Result {
	case verify.ResultVerified:
	case verify.ResultFailed:
		return r.fail(ExitRefused, v.Failure.Check, v.Failure.Path, v.Failure.Hint, "%s", v.Failure.Message)
	default:
		return r.fail(ExitCannotRun, v.Failure.Check, v.Failure.Path, v.Failure.Hint, "%s", v.Failure.Message)
	}

	// 4. Scope.
	scope, f := selectScope(v.Secrets, o)
	if f != nil {
		r.Failure, r.Code, r.Result = f, ExitCannotRun, "error"
		return r
	}
	if r.checkScope(v.Secrets, scope, l, o); r.Failure != nil {
		return r
	}
	for _, s := range scope {
		if err := repopath.Check(s.Path); err != nil {
			return r.fail(ExitCannotRun, "ledger", fmt.Sprintf("%q", s.Path), "rename the file on the operator's workstation, seal it again and merge it",
				"the host ledger cannot record this file's path: it %v", err)
		}
	}

	// 5. The ledger's rules (research R9), on a copy written only at step 8.
	next := ledger.Ledger{Entries: slices.Clone(l.Entries), AcceptedByHand: slices.Clone(l.AcceptedByHand)}
	refusal := Judge(&next, scope, r.at, func(s verify.HostSecret, status string) {
		r.Files = append(r.Files, File{Path: s.Path, Variables: s.Variables, Status: status})
	})
	if refusal != nil {
		detail := refusal.Detail
		if e := l.Minted(refusal.Identity); e != nil {
			for _, d := range v.Deletions {
				if d.MintedFor == e.MintedFor && d.Name == e.Name && d.DeletedSHA256 == e.ContentSHA256 {
					detail += fmt.Sprintf(". The deletion approval %s retires this name, but this host never deployed the repository without the secret, so its ledger still holds it: if the new secret is meant, accept it by hand", d.Path)
				}
			}
		}
		return r.fail(ExitRefused, "ledger", refusal.Path, refusal.Hint(o.Scope), "%s", detail)
	}
	r.Absent = markAbsent(&next, scope, o, r.at)
	r.Retired = retire(&next, v.Deletions, o, r.at)
	r.Dropped = dropUnused(&next, l, scope, o)

	// 6. Decrypt, one file at a time.
	var plain [][]byte
	defer func() {
		for _, b := range plain {
			clear(b)
		}
	}()
	leaks := func(msg string) bool {
		for _, b := range plain {
			if containsValue(msg, b) {
				return true
			}
		}
		return false
	}
	var lines [][]byte
	seen := map[string]string{}
	for _, s := range scope {
		b, err := sopsrun.Decrypt(ctx, o.Repo, s.Path, s.Data, leaks)
		if err != nil {
			return r.fail(ExitCannotRun, "sops", s.Path, "check the host's age key (sops finds it, as SOPS_AGE_KEY_FILE or its default place) and that the file is encrypted to it", "%v", err)
		}
		plain = append(plain, b)
		ls, names, err := parseDotenv(b)
		if err != nil {
			return r.fail(ExitRefused, "decrypted", s.Path, "", "the decrypted file %v", err)
		}
		// A hand-written value Docker Compose would change on its way to the container is
		// refused, naming the variable, never the value (final M6 review J1).
		if u := envsafe.Lines(b); u != nil {
			return r.fail(ExitRefused, "compose-value", s.Path, "change the value with mintmark edit "+repopath.ShellQuote(s.Path)+" on the operator's workstation, and merge it",
				"%s's value would not reach the app unchanged: %s", u.Name, u.Reason)
		}
		if !slices.Equal(names, s.Variables) {
			return r.fail(ExitRefused, "decrypted", s.Path, "", "the decrypted file defines %s, but its receipt or seal names %s",
				strings.Join(names, ", "), strings.Join(s.Variables, ", "))
		}
		// 7. A name in two files.
		for _, n := range names {
			if other, ok := seen[n]; ok {
				return r.fail(ExitRefused, "duplicate-name", s.Path, "keep each variable in one file for this host and service",
					"%s is defined in both %s and %s: the .env would hold one of them silently", n, other, s.Path)
			}
			seen[n] = s.Path
		}
		lines = append(lines, ls...)
	}
	for _, f := range r.Files {
		r.Variables += len(f.Variables)
	}

	// 8. The ledger, then the .env: a failure between the two leaves the ledger ahead of the
	// host, which can only cause an extra refusal later, never let a change past the ledger.
	var env []byte
	for _, l := range lines {
		env = append(append(env, l...), '\n')
	}
	defer clear(env)
	if err := ledger.Write(o.Ledger, &next); err != nil {
		return r.fail(ExitCannotRun, "ledger", o.Ledger, "", "cannot write the ledger %s: %v (nothing was written)", o.Ledger, err)
	}
	r.LedgerSaved = true
	if err := writeEnvFn(o.Out, env); err != nil {
		// The ledger is saved: what it dropped and retired stands, and is still reported.
		retired, dropped, absent := r.Retired, r.Dropped, r.Absent
		r.fail(ExitCannotRun, "out", o.Out, "fix the cause, then render the same revision again",
			"cannot write %s: %v", o.Out, err)
		r.Retired, r.Dropped, r.Absent = retired, dropped, absent
		return r
	}
	return r
}

// checkOutIgnored refuses an --out inside the checkout that Git does not ignore: a plaintext
// output there could be committed. verify's env-plaintext check also catches one named exactly
// .env; any other name relies on this check alone.
func checkOutIgnored(repo, out string) *Failure {
	// Git runs at the checkout's top, so a relative --out is made absolute (from the folder
	// render runs in) and its folder's symlinks resolved, as repo's are, before Git is asked
	// about it (phase 9 re-review 2, M1).
	abs := out
	if a, err := filepath.Abs(out); err == nil {
		if d, err := filepath.EvalSymlinks(filepath.Dir(a)); err == nil {
			a = filepath.Join(d, filepath.Base(a))
		}
		abs = a
	}
	inside, err := verify.InsideDir(repo, abs)
	if err != nil || !inside {
		return nil
	}
	ignored, err := gitread.Ignored(repo, abs)
	switch {
	case err != nil:
		return &Failure{Check: "out", Path: out, Detail: fmt.Sprintf("cannot ask Git whether %s is ignored: %v", out, err)}
	case !ignored:
		return &Failure{Check: "out", Path: out, Detail: out + " is inside the repository and not ignored by Git",
			Hint: "add it to .gitignore, or write the .env outside the checkout"}
	}
	// The temporary file writeEnv puts beside it holds the same plaintext until the rename: if
	// render is killed meanwhile it stays, so Git must ignore it too (phase 9 re-review R-J1).
	probe := filepath.Join(filepath.Dir(abs), strings.TrimSuffix(tempPattern(out), "*")+"0")
	ignored, err = gitread.Ignored(repo, probe)
	switch {
	case err != nil:
		return &Failure{Check: "out", Path: out, Detail: fmt.Sprintf("cannot ask Git whether %s's temporary file is ignored: %v", out, err)}
	case !ignored:
		return &Failure{Check: "out", Path: out, Detail: "render's temporary file beside " + out + " (" + tempPattern(out) +
			") is inside the repository and not ignored by Git: if render were stopped while writing, it would hold the values",
			Hint: "add this line to .gitignore: *.mintmark-tmp-*"}
	}
	return nil
}

// tempPattern is the name pattern of the temporary file writeEnv writes beside out.
func tempPattern(out string) string {
	return "." + path.Base(filepath.ToSlash(out)) + ".mintmark-tmp-*"
}

// ledgerFolder checks that the ledger's folder exists; with --init-ledger it creates it, 0700.
func ledgerFolder(o Options) *Failure {
	dir := filepath.Dir(o.Ledger)
	fi, err := os.Stat(dir)
	switch {
	case err == nil && fi.IsDir():
		return nil
	case err == nil:
		return &Failure{Check: "ledger", Path: dir, Detail: "the ledger's folder " + dir + " is not a folder"}
	case errors.Is(err, fs.ErrNotExist) && o.InitLedger:
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return &Failure{Check: "ledger", Path: dir, Detail: fmt.Sprintf("cannot create the ledger's folder %s: %v", dir, err)}
		}
		return nil
	case errors.Is(err, fs.ErrNotExist):
		return &Failure{Check: "ledger", Path: dir, Detail: "the ledger's folder " + dir + " does not exist",
			Hint: "on a new or rebuilt host run once with --init-ledger, which creates it; otherwise restore the ledger from backup"}
	}
	return &Failure{Check: "ledger", Path: dir, Detail: fmt.Sprintf("cannot read the ledger's folder %s: %v", dir, err)}
}

// checkOut refuses an --out whose folder is missing, or that is a symlink or not a regular file.
func checkOut(out string) error {
	if fi, err := os.Stat(filepath.Dir(out)); err != nil || !fi.IsDir() {
		return fmt.Errorf("the folder of %s does not exist", out)
	}
	fi, err := os.Lstat(out)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symbolic link: give the path of the file itself", out)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", out)
	}
	return nil
}

// selectScope picks the secrets render writes (step 4): every dotenv secret file under the folder,
// or a service's minted files plus each --include, which must be a sealed dotenv secret file.
func selectScope(all []verify.HostSecret, o Options) ([]verify.HostSecret, *Failure) {
	var out []verify.HostSecret
	if o.Service == "" {
		for _, s := range all {
			if s.Dotenv {
				out = append(out, s)
			}
		}
		return out, nil
	}
	byPath := map[string]verify.HostSecret{}
	for _, s := range all {
		byPath[s.Path] = s
		if s.Kind == verify.KindMintedSecret && s.Service == o.Service {
			out = append(out, s)
		}
	}
	for _, inc := range o.Include {
		s, ok := byPath[inc]
		if !ok || s.Kind != verify.KindSealedSecret || !s.Dotenv {
			return nil, &Failure{Check: "usage", Path: inc, Detail: "--include " + inc + " is not a sealed dotenv secret file under --dir"}
		}
		if !slices.ContainsFunc(out, func(x verify.HostSecret) bool { return x.Path == inc }) {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b verify.HostSecret) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

// checkScope refuses a render that found nothing to write for a service or folder this host's ledger
// has never held: most likely a misspelled one, whose empty .env would take the app's secrets away.
// Where the ledger has held it, its last secret was removed, and the render goes on. With only
// included files in scope it adds a note: that is how a service with no minted secret deploys, and
// also what a misspelled --service looks like.
func (r *Result) checkScope(all, scope []verify.HostSecret, l *ledger.Ledger, o Options) {
	var services []string
	minted := false
	for _, s := range all {
		if s.Kind == verify.KindMintedSecret {
			services = append(services, s.Service)
			minted = minted || s.Service == o.Service
		}
	}
	slices.Sort(services)
	here := "No service has minted files here"
	if services = slices.Compact(services); len(services) > 0 {
		here = "Services with minted files here: " + strings.Join(services, ", ")
	}
	switch {
	case len(scope) > 0:
		if o.Service != "" && !minted {
			r.Notes = append(r.Notes, "no minted file here belongs to the service "+o.Service+": only the included files were written. "+here)
		}
	case slices.ContainsFunc(l.Entries, func(e ledger.Entry) bool { return covers(&e, o) }):
	case o.Service != "":
		r.fail(ExitCannotRun, "scope", o.Dir, "check --service and --dir. "+here+". If the service has no secrets, remove render from its deploy",
			"no secret file here belongs to the service %s, and this host has never deployed one for it", o.Service)
	default:
		r.fail(ExitCannotRun, "scope", o.Dir, "check --dir. If this host has no secrets, remove render from its deploy",
			"this folder holds no dotenv secret file, and this host has never deployed one from it")
	}
}

// Judge applies the ledger's rules to every secret in scope, in order, reporting each one's status
// to each, and stops at the first refusal.
func Judge(l *ledger.Ledger, scope []verify.HostSecret, at time.Time, each func(s verify.HostSecret, status string)) *ledger.Refusal {
	in := map[string]bool{}
	for _, s := range scope {
		ls := LedgerSecret(s)
		in[ls.Kind+"\x00"+ls.Identity()] = true
	}
	inScope := func(kind, id string) bool { return in[kind+"\x00"+id] }
	for _, s := range scope {
		status, refusal := l.Judge(LedgerSecret(s), at, inScope)
		if refusal != nil {
			return refusal
		}
		each(s, status)
	}
	return nil
}

// LedgerSecret is s as the ledger rules see it.
func LedgerSecret(s verify.HostSecret) ledger.Secret {
	ls := ledger.Secret{Kind: ledger.KindSealed, Path: s.Path, ContentSHA256: s.ContentSHA256, SignedAt: s.SignedAt,
		Variables: s.Variables}
	if s.Kind == verify.KindMintedSecret {
		ls.Kind, ls.Name, ls.MintedFor, ls.Service, ls.Rotation = ledger.KindMinted, s.Name, s.MintedFor, s.Service, s.Rotation
	}
	if a := s.ApprovalFields; a != nil {
		ls.Approval = &ledger.Approval{File: s.Approval, MintedFor: a.MintedFor, Name: a.Name, Path: a.Path,
			FromSHA256: a.FromSHA256, ToSHA256: a.ToSHA256, Reason: a.Reason}
	}
	return ls
}

// retire marks retired every absent minted entry this render covers that a verified deletion
// approval matches: its minted_for and name, and its deleted_sha256 the entry's content (research
// R10). A retired name no longer constrains a new secret. Removing the approval later undoes
// nothing.
func retire(l *ledger.Ledger, ds []verify.HostDeletion, o Options, at time.Time) []string {
	out := []string{}
	for i := range l.Entries {
		e := &l.Entries[i]
		if e.Kind != ledger.KindMinted || e.Status != ledger.StatusAbsent || !covers(e, o) {
			continue
		}
		for _, d := range ds {
			if d.MintedFor == e.MintedFor && d.Name == e.Name && d.DeletedSHA256 == e.ContentSHA256 {
				e.Status, e.ChangedAt = ledger.StatusRetired, at
				out = append(out, e.Name)
				break
			}
		}
	}
	return out
}

// covers reports whether a render with o is about the entry: under its folder and, with
// --service, of that service or included.
func covers(e *ledger.Entry, o Options) bool {
	if !under(e.Path, o.Dir) {
		return false
	}
	return o.Service == "" || (e.Kind == ledger.KindMinted && e.Service == o.Service) || slices.Contains(o.Include, e.Path)
}

// dropUnused removes every acceptance by hand that this render covers and did not use (#40,
// contract ledger-and-mint.md): its identity is in scope, by a secret in scope or a ledger entry
// under the render's folder and service, and no secret in scope brings the content it accepted.
// A matching one was already used up by the rules at step 5. One outside the scope is kept, for
// the render that does cover it. There is no time-based expiry.
func dropUnused(next, before *ledger.Ledger, scope []verify.HostSecret, o Options) []Dropped {
	brings := map[string]bool{} // identity + content
	present := map[string]bool{}
	for _, s := range scope {
		ls := LedgerSecret(s)
		present[ls.Identity()] = true
		brings[ls.Identity()+"\x00"+s.ContentSHA256] = true
		if ls.Kind == ledger.KindSealed {
			// The forbidden-name rule accepts a name a sealed file defines: such a file brings
			// that acceptance's content, but does not put the name in scope, since the minted
			// secret of that name may belong to another service (final review).
			for _, n := range s.Variables {
				brings[n+"\x00"+s.ContentSHA256] = true
			}
		}
	}
	covered := func(id string) bool {
		if present[id] {
			return true
		}
		for _, l := range []*ledger.Ledger{before, next} {
			for _, e := range []*ledger.Entry{l.Minted(id), l.Sealed(id)} {
				if e != nil && covers(e, o) {
					return true
				}
			}
		}
		return false
	}
	out := []Dropped{}
	next.AcceptedByHand = slices.DeleteFunc(next.AcceptedByHand, func(p ledger.Pending) bool {
		if !covered(p.Identity) || brings[p.Identity+"\x00"+p.ToSHA256] {
			return false
		}
		out = append(out, Dropped{Identity: p.Identity, AcceptedAt: p.AcceptedAt.UTC().Format(time.RFC3339)})
		return true
	})
	return out
}

// markAbsent marks absent every present entry this render covers whose secret is gone: an entry
// under the folder (and, with --service, of that service or included) not in scope.
func markAbsent(l *ledger.Ledger, scope []verify.HostSecret, o Options, at time.Time) []string {
	inScope := map[string]bool{}
	for _, s := range scope {
		if s.Kind == verify.KindMintedSecret {
			inScope[ledger.KindMinted+"\x00"+s.Name] = true
		} else {
			inScope[ledger.KindSealed+"\x00"+s.Path] = true
		}
	}
	var out []string
	for i := range l.Entries {
		e := &l.Entries[i]
		if e.Status != ledger.StatusPresent || inScope[e.Kind+"\x00"+e.Identity()] || !covers(e, o) {
			continue
		}
		e.Status, e.ChangedAt = ledger.StatusAbsent, at
		out = append(out, e.Identity())
	}
	return out
}

func under(p, dir string) bool {
	return dir == "." || p == dir || strings.HasPrefix(p, dir+"/")
}

// dotenvName is a variable name as check 5 and seals allow it.
var dotenvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// parseDotenv splits decrypted dotenv text into NAME=value lines, leaving out blank lines and
// comments. Errors never quote a line.
func parseDotenv(b []byte) (lines [][]byte, names []string, err error) {
	if len(b) > 0 && b[len(b)-1] != '\n' {
		return nil, nil, errors.New("does not end with a line break")
	}
	n := 0
	for len(b) > 0 {
		n++
		i := bytes.IndexByte(b, '\n')
		l := b[:i]
		b = b[i+1:]
		switch {
		case len(l) == 0 || l[0] == '#':
			continue
		case slices.Contains(l, '\r') || slices.Contains(l, 0):
			return nil, nil, fmt.Errorf("has a carriage return or NUL on line %d", n)
		}
		eq := bytes.IndexByte(l, '=')
		if eq < 1 || !dotenvName.Match(l[:eq]) {
			return nil, nil, fmt.Errorf("has a line %d that is not NAME=value", n)
		}
		names = append(names, string(l[:eq]))
		lines = append(lines, l)
	}
	return lines, names, nil
}

// containsValue reports whether msg holds a value from the decrypted text b.
func containsValue(msg string, b []byte) bool {
	for len(b) > 0 {
		l, rest, _ := bytes.Cut(b, []byte{'\n'})
		b = rest
		if _, v, ok := bytes.Cut(l, []byte{'='}); ok && len(v) >= 4 && bytes.Contains([]byte(msg), v) {
			return true
		}
	}
	return false
}

// writeEnvFn is writeEnv; a test replaces it to make the .env write fail after the ledger's.
var writeEnvFn = writeEnv

// writeEnv writes the .env atomically, mode 0600: temporary file beside it, synced, renamed, the
// folder synced. A failure leaves the previous .env and no temporary file.
func writeEnv(out string, data []byte) error {
	dir := filepath.Dir(out)
	f, err := os.CreateTemp(dir, tempPattern(out))
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, out); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
