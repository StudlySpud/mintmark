package render

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/StudlySpud/mintmark/internal/ledger"
	"github.com/StudlySpud/mintmark/internal/verify"
)

// Acceptance is a ledger refusal that mintmark ledger accept (F73 break glass) is about to record
// as accepted by hand. It holds the ledger's lock until Close.
type Acceptance struct {
	Refusal *ledger.Refusal
	Secret  verify.HostSecret // the file whose deploy was refused
	Old     ledger.Entry      // what the ledger holds for the identity
	lock    *ledger.Lock
	l       *ledger.Ledger
	path    string
	at      time.Time
}

// PrepareAccept takes the lock and runs render's steps 2 to 5 for the secret target (a minted
// secret's name, or a sealed file's repository path): it succeeds only when step 5 refuses that
// secret and the refusal is one the operator may pass by hand. o.Service and o.Include give the
// render's scope; o.Out is not used. The Result carries the failure, if any, with render's exit status.
func PrepareAccept(o Options, target string) (*Acceptance, *Result) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	r := &Result{Result: "refused", Files: []File{}, Retired: []string{}, Dropped: []Dropped{}, at: now().UTC().Truncate(time.Second)}
	timeout := o.LockTimeout
	if timeout == 0 {
		timeout = DefaultLockTimeout
	}
	lock, err := ledger.TakeLock(o.Ledger, timeout)
	if err != nil {
		return nil, r.fail(ExitCannotRun, "lock", o.Ledger+ledger.LockSuffix, "", "%v", err)
	}
	ok := false
	defer func() {
		if !ok {
			lock.Unlock()
		}
	}()
	l, err := ledger.Load(o.Ledger)
	switch {
	case errors.Is(err, ledger.ErrMissing):
		return nil, r.fail(ExitCannotRun, "ledger", o.Ledger, "a host with no ledger refuses nothing: run mintmark render (with --init-ledger on a new host)",
			"no ledger at %s", o.Ledger)
	case err != nil:
		return nil, r.fail(ExitCannotRun, "ledger", o.Ledger, "restore the ledger from backup, or fix it by hand", "%v", err)
	}
	v := verify.Run(verify.Options{Repo: o.Repo, Paths: []string{o.Dir}, AllowedSigners: o.AllowedSigners,
		OperatorSigners: o.OperatorSigners, Host: true})
	switch v.Result {
	case verify.ResultVerified:
	case verify.ResultFailed:
		return nil, r.fail(ExitRefused, v.Failure.Check, v.Failure.Path, "the repository fails verify, so nothing in it can be accepted: fix that first",
			"%s", v.Failure.Message)
	default:
		return nil, r.fail(ExitCannotRun, v.Failure.Check, v.Failure.Path, v.Failure.Hint, "%s", v.Failure.Message)
	}
	// The same scope as the render it unblocks (review L1): the forbidden-name rule depends on it.
	scope, f := selectScope(v.Secrets, o)
	if f != nil {
		return nil, r.fail(ExitCannotRun, f.Check, f.Path, f.Hint, "%s", f.Detail)
	}
	in := map[string]bool{}
	for _, s := range scope {
		ls := LedgerSecret(s)
		in[ls.Kind+"\x00"+ls.Identity()] = true
	}
	inScope := func(kind, id string) bool { return in[kind+"\x00"+id] }
	found := false
	for _, s := range scope {
		ls := LedgerSecret(s)
		if ls.Identity() != target && !slices.Contains(ls.Variables, target) {
			continue
		}
		found = true
		trial := ledger.Ledger{Entries: slices.Clone(l.Entries), AcceptedByHand: slices.Clone(l.AcceptedByHand)}
		_, refusal := trial.Judge(ls, r.at, inScope)
		if refusal == nil || refusal.Identity != target {
			continue
		}
		if !refusal.ByHand {
			return nil, r.fail(ExitRefused, "ledger", s.Path, "", "%s cannot be accepted by hand: %s", target, refusal.Detail)
		}
		a := &Acceptance{Refusal: refusal, Secret: s, lock: lock, l: l, path: o.Ledger, at: r.at}
		if old := findEntry(l, refusal); old != nil {
			a.Old = *old
		}
		ok = true
		return a, nil
	}
	if !found {
		return nil, r.fail(ExitCannotRun, "usage", o.Dir, "", "no dotenv secret file under %s is %s or defines it", o.Dir, target)
	}
	return nil, r.fail(ExitRefused, "ledger", "", "", "nothing to accept: render would deploy %s as the repository has it now, or it was already accepted", target)
}

func findEntry(l *ledger.Ledger, r *ledger.Refusal) *ledger.Entry {
	if e := l.Minted(r.Identity); e != nil {
		return e
	}
	return l.Sealed(r.Identity)
}

// Commit records the acceptance (identity and the exact new content) and writes the ledger. The
// next render that sees that content passes it once.
func (a *Acceptance) Commit() error {
	a.l.AcceptedByHand = slices.DeleteFunc(a.l.AcceptedByHand, func(p ledger.Pending) bool { return p.Identity == a.Refusal.Identity })
	a.l.AcceptedByHand = append(a.l.AcceptedByHand, ledger.Pending{Identity: a.Refusal.Identity, FromSHA256: a.Refusal.From, ToSHA256: a.Refusal.To, AcceptedAt: a.at})
	if err := ledger.Write(a.path, a.l); err != nil {
		return fmt.Errorf("cannot write the ledger %s: %v", a.path, err)
	}
	return nil
}

// At is when the acceptance is recorded.
func (a *Acceptance) At() time.Time { return a.at }

// Close releases the lock.
func (a *Acceptance) Close() { a.lock.Unlock() }
