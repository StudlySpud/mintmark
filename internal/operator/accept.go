package operator

import (
	"errors"
	"fmt"
	"github.com/StudlySpud/mintmark/internal/deletion"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/approval"
	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/rotation"
	"github.com/StudlySpud/mintmark/internal/seal"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
)

// AcceptOptions are mintmark accept's flags and file.
type AcceptOptions struct {
	Repo, Base, Key, OperatorSigners string
	Reason                           string // --reason; empty: asked on the terminal
	Confirm                          ConfirmOptions
	File                             string
}

// version is one side of the transition an approval covers.
type version struct {
	hash string
	at   time.Time
	ref  string // where it is: the base ref, or "this change"
}

// Accept writes <file>.accept, the operator's signed approval of the one transition the file
// makes between the base and the working tree: a forbidden secret given new content, or a
// rollback to an older receipt or seal (FR-024, F83). It refuses when no approval is needed.
func Accept(io *IO, o AcceptOptions) int {
	repo, err := Repo(o.Repo)
	if err != nil {
		return report(io, err)
	}
	abs, err := evalAbs(repo)
	if err != nil {
		return report(io, CannotRun("cannot resolve %s", repo))
	}
	if _, err := os.Lstat(o.File); errors.Is(err, fs.ErrNotExist) {
		return acceptDeletion(io, o, repo, abs)
	}
	rel, err := repoRel(abs, o.File)
	if err != nil {
		return report(io, err)
	}
	if !isSOPSFile(repo, rel) {
		return report(io, CannotRun("%s is not a SOPS-encrypted file, so there is nothing to approve. Nothing was written.", rel))
	}
	commit, err := openBase(io, repo, o.Base)
	if err != nil {
		return report(io, err)
	}

	fields, from, to, why, err := transition(repo, rel, commit)
	if err != nil {
		return report(io, err)
	}

	if fields.Sealed() {
		if err := approval.CheckPath(fields.Path); err != nil {
			return report(io, CannotRun("an approval cannot name %q: its path %v. Rename the file first. Nothing was written.", fields.Path, err))
		}
	}

	op, err := loadOperator(io, repo, o.Key, o.OperatorSigners)
	if err != nil {
		return report(io, err)
	}
	if fields.Sealed() {
		fmt.Fprintf(io.Stdout, "approval for the sealed file %s (%s)\n", rel, why)
	} else {
		fmt.Fprintf(io.Stdout, "approval for %s minted for %s (%s)\n", fields.Name, fields.MintedFor, why)
	}
	verb := "minted"
	if fields.Sealed() {
		verb = "sealed"
	}
	for _, v := range []struct {
		label string
		v     version
	}{{"from", from}, {"to", to}} {
		fmt.Fprintf(io.Stdout, "  %-4s  content_sha256 %s  %s %s  (%s)\n", v.label, v.v.hash, verb, v.v.at.UTC().Format(receipt.TimeLayout), v.v.ref)
	}

	reason := o.Reason
	if reason == "" {
		if o.Confirm.Yes || o.Confirm.DryRun || !io.IsTerminal() {
			if !o.Confirm.DryRun {
				return report(io, CannotRun("no reason given: give --reason, or run on a terminal to type it. Nothing was written."))
			}
			reason = "(dry run)"
		} else {
			fmt.Fprint(io.Stdout, "Reason (1 to 200 characters, kept in the approval): ")
			reason = strings.TrimSpace(readLine(io.Stdin))
		}
	}
	if err := receipt.CheckComment(reason); err != nil {
		return report(io, CannotRun("the reason %v: it is 1 to 200 characters of printable text, with no leading or trailing space. Nothing was written.", err))
	}

	var plan Plan
	plan.Add("accept", rel, "writes "+rel+approvalSuffix+"; brings its folder's mintmark.index up to date")
	if proceed, code := Confirm(io, &plan, o.Confirm); !proceed {
		return code
	}
	fields.Reason, fields.AcceptedBy = reason, op.name
	fields.AcceptedAt = time.Now().UTC().Truncate(time.Second)
	m := approval.Emit(fields)
	sig, err := op.signVerified(approval.Namespace, m)
	if err != nil {
		return report(io, Failed("%s: %v; the approval was not written", rel, err))
	}
	signed := approval.Assemble(m, sig)
	if _, err := approval.Parse(signed); err != nil {
		return report(io, Failed("%s: the approval could not be read back (%v); it was not written", rel, err))
	}
	if err := signers.WriteAtomic(filepath.Join(repo, filepath.FromSlash(rel))+approvalSuffix, signed, 0o644); err != nil {
		return report(io, Failed("writing %s%s: %v", rel, approvalSuffix, err))
	}
	fmt.Fprintf(io.Stdout, "wrote %s%s\n", rel, approvalSuffix)
	// A rollback restores an older file, which its folder's index does not list yet: the command
	// that approves also keeps the index, as for a deletion (final M6 review R2).
	if err := refreshIndexes(io, repo, []string{rel}, nil); err != nil {
		return report(io, Failed("%s%s was written, but the secrets index was not updated: %v; run mintmark index", rel, approvalSuffix, err))
	}
	return ClosingVerify(io, repo, true)
}

const approvalSuffix = ".accept"

// transition works out what the approval covers, never decrypting: for a minted file, by its
// receipt's minted_for and name, against the base's receipt for that identity; for a sealed
// file, by path. why says which kind of change needs approving.
func transition(repo, rel string, commit *gitread.Commit) (f approval.Fields, from, to version, why string, err error) {
	data, err := readBounded(filepath.Join(repo, filepath.FromSlash(rel)))
	if err != nil {
		return f, from, to, "", CannotRun("reading %s: %v", rel, err)
	}
	baseRef := commit.Ref()
	rc, minted, rerr := mintedRecord(repo, rel)
	switch {
	case minted:
		if rerr != nil {
			return f, from, to, "", CannotRun("%s's receipt: %v", rel, rerr)
		}
		file, err := sopsfile.Parse(rel, data)
		if err != nil {
			return f, from, to, "", CannotRun("%s: %v", rel, err)
		}
		base, err := baseReceipts(commit)
		if err != nil {
			return f, from, to, "", err
		}
		at, replaces := predecessor(repo, base, rc)
		if at == "" {
			return f, from, to, "", Failed("%s for %s is not at %s: a new secret needs no approval. Nothing was written.", rc.Name, rc.MintedFor, baseRef)
		}
		brc := base[at]
		bfile, err := baseFile(commit, at)
		if err != nil {
			return f, from, to, "", err
		}
		if brc.Rotation == receipt.RotationForbidden && rc.Rotation != receipt.RotationForbidden {
			return f, from, to, "", Failed("%s is rotation: forbidden at %s, and its new receipt says rotation: %s. A forbidden secret\n"+
				"stays forbidden after a rotation, and verify refuses this change even with an approval: mint\n"+
				"the replacement with \"rotation\": \"forbidden\". Nothing was written.", rel, baseRef, rc.Rotation)
		}
		f.MintedFor, f.Name = rc.MintedFor, rc.Name
		from = version{bfile.ContentHash, brc.MintedAt, baseRef}
		to = version{file.ContentHash, rc.MintedAt, "this change"}
		switch {
		case from.hash == to.hash:
			return f, from, to, "", Failed("%s has the same content as at %s: there is no change to approve. Nothing was written.", rel, baseRef)
		case to.at.Before(from.at):
			why = "a rollback to an older receipt"
		case brc.Rotation == receipt.RotationForbidden:
			why = "rotation: forbidden at " + baseRef
			if replaces {
				why += fmt.Sprintf("; this file replaces %s for %s at %s, which this change deletes", brc.Name, brc.MintedFor, at)
			}
		default:
			return f, from, to, "", Failed("%s is rotation: allowed at %s, and this is not a rollback: the change needs no approval. Nothing was written.", rel, baseRef)
		}
	case exists(repo, rel+".seal"):
		sdata, err := readBounded(filepath.Join(repo, filepath.FromSlash(rel)) + ".seal")
		if err != nil {
			return f, from, to, "", CannotRun("reading %s.seal: %v", rel, err)
		}
		s, err := seal.Parse(sdata)
		if err != nil {
			return f, from, to, "", CannotRun("%s.seal: %v", rel, err)
		}
		hash, err := sealedHash(rel, data)
		if err != nil {
			return f, from, to, "", CannotRun("%s: %v", rel, err)
		}
		bdata, ok, err1 := commit.Read(rel, sopsfile.MaxFileSize)
		bseal, ok2, err2 := commit.Read(rel+".seal", seal.MaxSize)
		if err1 != nil || err2 != nil {
			return f, from, to, "", CannotRun("reading %s at %s: %v", rel, baseRef, firstErr(err1, err2))
		}
		if !ok || !ok2 {
			return f, from, to, "", Failed("%s is not sealed at %s: a new file needs no approval. Nothing was written.", rel, baseRef)
		}
		bs, err := seal.Parse(bseal)
		if err != nil {
			return f, from, to, "", CannotRun("%s.seal at %s: %v", rel, baseRef, err)
		}
		bhash, err := sealedHash(rel, bdata)
		if err != nil {
			return f, from, to, "", CannotRun("%s at %s: %v", rel, baseRef, err)
		}
		f.Path = rel
		from = version{bhash, bs.SealedAt, baseRef}
		to = version{hash, s.SealedAt, "this change"}
		switch {
		case from.hash == to.hash:
			return f, from, to, "", Failed("%s has the same content as at %s: there is no change to approve. Nothing was written.", rel, baseRef)
		case !to.at.Before(from.at):
			return f, from, to, "", Failed("%s is sealed again with new content, which needs no approval; only a rollback to an\nolder seal does. Nothing was written.", rel)
		}
		why = "a rollback to an older seal"
	default:
		return f, from, to, "", CannotRun("%s has neither a receipt nor a seal: run mintmark seal on it first. Nothing was written.", rel)
	}
	f.FromSHA256, f.ToSHA256 = from.hash, to.hash
	return f, from, to, why, nil
}

// parseRecord parses what stands for a minted file's receipt: the receipt, or the operator's
// minted-file seal that replaced it (#28), whose fields count as the receipt's.
func parseRecord(data []byte) (*receipt.Receipt, error) {
	if seal.IsMinted(data) {
		m, err := seal.ParseMinted(data)
		if err != nil {
			return nil, err
		}
		return &receipt.Receipt{Fields: m.Receipt()}, nil
	}
	return receipt.Parse(data)
}

// mintedRecord reads rel's receipt, or its minted-file seal, from the working tree; ok is false
// when it has neither.
func mintedRecord(repo, rel string) (rc *receipt.Receipt, ok bool, err error) {
	abs := filepath.Join(repo, filepath.FromSlash(rel))
	if exists(repo, rel+".mint") {
		data, err := readBounded(abs + ".mint")
		if err != nil {
			return nil, true, err
		}
		rc, err := receipt.Parse(data)
		return rc, true, err
	}
	if exists(repo, rel+".seal") {
		data, err := readBounded(abs + ".seal")
		if err != nil || !seal.IsMinted(data) {
			return nil, false, err
		}
		rc, err := parseRecord(data)
		return rc, true, err
	}
	return nil, false, nil
}

// baseReceipts reads every receipt of the base that parses, by its secret file's path.
func baseReceipts(commit *gitread.Commit) (map[string]*receipt.Receipt, error) {
	files, err := commit.Files()
	if err != nil {
		return nil, CannotRun("%v", err)
	}
	var mints []gitread.File
	for _, file := range files {
		if (strings.HasSuffix(file.Path, ".mint") || strings.HasSuffix(file.Path, ".seal")) && file.Mode == gitread.Regular {
			mints = append(mints, file)
		}
	}
	out := map[string]*receipt.Receipt{}
	err = commit.ReadAll(mints, max(receipt.MaxSize, seal.MaxSize), func(file gitread.File, c gitread.Content) error {
		if strings.HasSuffix(file.Path, ".seal") && !seal.IsMinted(c.Head) {
			return nil // a hand-written file's seal
		}
		if rc, err := parseRecord(c.Head); err == nil {
			out[strings.TrimSuffix(strings.TrimSuffix(file.Path, ".mint"), ".seal")] = rc
		}
		return nil
	})
	if err != nil {
		return nil, CannotRun("%v", err)
	}
	return out, nil
}

// workingReceipts reads every receipt in the files Git would commit, as verify does, by its
// secret file's path.
func workingReceipts(repo string) map[string]*receipt.Receipt {
	out := map[string]*receipt.Receipt{}
	rels, err := gitread.WorkingFiles(repo)
	if err != nil {
		return out
	}
	for _, rel := range rels {
		if !strings.HasSuffix(rel, ".mint") && !strings.HasSuffix(rel, ".seal") {
			continue
		}
		data, err := readBounded(filepath.Join(repo, filepath.FromSlash(rel)))
		if err != nil || (strings.HasSuffix(rel, ".seal") && !seal.IsMinted(data)) {
			continue
		}
		if rc, err := parseRecord(data); err == nil {
			out[strings.TrimSuffix(strings.TrimSuffix(rel, ".mint"), ".seal")] = rc
		}
	}
	return out
}

// predecessor is the base path of the secret rc's file changes: the base's secret with rc's
// minted_for and name, or else the one it replaces under internal/rotation's rule, shared with
// verify (F46, F47). "" when there is none: rc is a new secret. replaces says the second.
func predecessor(repo string, base map[string]*receipt.Receipt, rc *receipt.Receipt) (at string, replaces bool) {
	var paths []string
	for p := range base {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		if b := base[p]; b.MintedFor == rc.MintedFor && b.Name == rc.Name {
			return p, false
		}
	}
	list := func(m map[string]*receipt.Receipt) []rotation.Secret {
		var out []rotation.Secret
		for p, r := range m {
			out = append(out, rotation.Secret{ID: rotation.ID{MintedFor: r.MintedFor, Name: r.Name},
				Service: r.Service, Rotation: r.Rotation, Path: p})
		}
		return out
	}
	old, ok := rotation.Replacements(list(base), list(workingReceipts(repo)))[rotation.ID{MintedFor: rc.MintedFor, Name: rc.Name}]
	if !ok {
		return "", false
	}
	for _, p := range paths {
		if b := base[p]; b.MintedFor == old.MintedFor && b.Name == old.Name {
			return p, true
		}
	}
	return "", false
}

// baseFile reads and parses the base's secret file at rel.
func baseFile(commit *gitread.Commit, rel string) (*sopsfile.File, error) {
	data, ok, err := commit.Read(rel, sopsfile.MaxFileSize)
	if err != nil || !ok {
		return nil, CannotRun("%s at %s cannot be read", rel, commit.Ref())
	}
	file, err := sopsfile.Parse(rel, data)
	if err != nil {
		return nil, CannotRun("%s at %s: %v", rel, commit.Ref(), err)
	}
	return file, nil
}

// sealedHash is a sealed file's content hash, as its seal records it (F65, F72).
func sealedHash(rel string, data []byte) (string, error) {
	if sopsfile.FormatFor(rel) == sopsfile.FormatDotenv {
		f, err := sopsfile.ParseSealed(rel, data)
		if err != nil {
			return "", err
		}
		return f.ContentHash, nil
	}
	m, err := sopsfile.Metadata(rel, data)
	if err != nil {
		return "", err
	}
	return m.ContentHash, nil
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// readLine reads one line a byte at a time, so that a later prompt still sees what follows.
func readLine(r io.Reader) string {
	var b strings.Builder
	one := make([]byte, 1)
	for b.Len() < 4096 {
		n, err := r.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				break
			}
			b.WriteByte(one[0])
		}
		if err != nil {
			break
		}
	}
	return b.String()
}

// acceptDeletion writes the deletion approval for a minted secret this change deletes: the file
// is gone from the working tree and has a receipt at the base (F47, #27, research R10). Only a
// rotation: forbidden secret needs one; for an allowed one it says so and writes nothing.
// resolveExisting resolves symbolic links in the nearest folder of the absolute, clean path p
// that still exists and appends the rest unchanged. Retiring a service usually removes its whole
// folder (git rm -r), so the deleted file's folder is often gone too (phase 7 review L1).
func resolveExisting(p string) (string, error) {
	tail := ""
	for d := filepath.Dir(p); ; d = filepath.Dir(d) {
		if tail == "" {
			tail = filepath.Base(p)
		}
		r, err := filepath.EvalSymlinks(d)
		if err == nil {
			return filepath.Join(r, tail), nil
		}
		if !errors.Is(err, fs.ErrNotExist) || filepath.Dir(d) == d {
			return "", err
		}
		tail = filepath.Join(filepath.Base(d), tail)
	}
}

func acceptDeletion(io *IO, o AcceptOptions, repo, abs string) int {
	fa, err := filepath.Abs(o.File)
	if err == nil {
		fa, err = resolveExisting(fa)
	}
	if err != nil {
		return report(io, CannotRun("%s: %v. Nothing was written.", o.File, err))
	}
	rel, err := filepath.Rel(abs, fa)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return report(io, CannotRun("%s is outside the repository. Nothing was written.", o.File))
	}
	rel = filepath.ToSlash(rel)
	commit, err := openBase(io, repo, o.Base)
	if err != nil {
		return report(io, err)
	}
	data, ok, err1 := commit.Read(rel, sopsfile.MaxFileSize)
	rdata, ok2, err2 := commit.Read(rel+".mint", receipt.MaxSize)
	if err2 == nil && !ok2 { // the operator's minted-file seal stands for the receipt (#28)
		var sdata []byte
		if sdata, ok2, err2 = commit.Read(rel+".seal", seal.MaxSize); ok2 && !seal.IsMinted(sdata) {
			ok2 = false
		}
		rdata = sdata
	}
	switch {
	case err1 != nil || err2 != nil:
		return report(io, CannotRun("reading %s at %s: %v", rel, commit.Ref(), firstErr(err1, err2)))
	case !ok:
		return report(io, CannotRun("%s does not exist here or at %s: there is nothing to approve. Nothing was written.", rel, commit.Ref()))
	case !ok2:
		return report(io, Failed("%s has no receipt at %s: only a minted rotation: forbidden secret needs a deletion\napproval. Nothing was written.", rel, commit.Ref()))
	}
	rc, err := parseRecord(rdata)
	if err != nil {
		return report(io, CannotRun("%s's receipt at %s: %v", rel, commit.Ref(), err))
	}
	file, err := sopsfile.Parse(rel, data)
	if err != nil {
		return report(io, CannotRun("%s at %s: %v", rel, commit.Ref(), err))
	}
	if rc.Rotation != receipt.RotationForbidden {
		return report(io, Failed("%s (%s for %s) is rotation: %s: deleting it needs no approval. Nothing was written.", rel, rc.Name, rc.MintedFor, rc.Rotation))
	}
	op, err := loadOperator(io, repo, o.Key, o.OperatorSigners)
	if err != nil {
		return report(io, err)
	}
	fmt.Fprintf(io.Stdout, "deletion approval for %s minted for %s (service %s, rotation: forbidden)\n", rc.Name, rc.MintedFor, rc.Service)
	fmt.Fprintf(io.Stdout, "  deleted  content_sha256 %s  minted %s  (%s, %s)\n", file.ContentHash, rc.MintedAt.UTC().Format(receipt.TimeLayout), rel, commit.Ref())
	fmt.Fprintf(io.Stdout, "  the data %s protects becomes unreadable once it is deleted; on every host that deployed it\n  the name is retired and may be minted afresh\n", rc.Name)

	reason := o.Reason
	if reason == "" {
		if o.Confirm.Yes || o.Confirm.DryRun || !io.IsTerminal() {
			if !o.Confirm.DryRun {
				return report(io, CannotRun("no reason given: give --reason, or run on a terminal to type it. Nothing was written."))
			}
			reason = "(dry run)"
		} else {
			fmt.Fprint(io.Stdout, "Reason (1 to 200 characters, kept in the approval): ")
			reason = strings.TrimSpace(readLine(io.Stdin))
		}
	}
	if err := receipt.CheckComment(reason); err != nil {
		return report(io, CannotRun("the reason %v: it is 1 to 200 characters of printable text, with no leading or trailing space. Nothing was written.", err))
	}
	out := deletion.PathFor(rc.MintedFor, rc.Name)
	var plan Plan
	// An approval or seal left beside the deleted file (from a past approved rotation) belongs
	// to nothing once it is gone: it is removed with it (final M6 review R3).
	var leftovers []string
	for _, suf := range []string{approvalSuffix, ".seal"} {
		if exists(repo, rel+suf) {
			leftovers = append(leftovers, rel+suf)
		}
	}
	plan.Add("approve deletion", rel, "writes "+out+"; takes "+rel+" out of its folder's mintmark.index")
	for _, l := range leftovers {
		plan.Add("remove", l, "left beside the deleted file")
	}
	if proceed, code := Confirm(io, &plan, o.Confirm); !proceed {
		return code
	}
	f := deletion.Fields{MintedFor: rc.MintedFor, Name: rc.Name, Service: rc.Service, DeletedSHA256: file.ContentHash,
		Reason: reason, AcceptedBy: op.name, AcceptedAt: time.Now().UTC().Truncate(time.Second)}
	m := deletion.Emit(f)
	sig, err := op.signVerified(deletion.Namespace, m)
	if err != nil {
		return report(io, Failed("%s: %v; the deletion approval was not written", rel, err))
	}
	dst := filepath.Join(repo, filepath.FromSlash(out))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return report(io, Failed("creating the folder of %s: %v", out, err))
	}
	if err := signers.WriteAtomic(dst, deletion.Assemble(m, sig), 0o644); err != nil {
		return report(io, Failed("writing %s: %v", out, err))
	}
	fmt.Fprintf(io.Stdout, "wrote %s\n", out)
	for _, l := range leftovers {
		if err := os.Remove(filepath.Join(repo, filepath.FromSlash(l))); err != nil {
			return report(io, Failed("%s was written, but %s could not be removed: %v; remove it by hand", out, l, err))
		}
		fmt.Fprintf(io.Stdout, "removed %s\n", l)
	}
	// The deleted file's folder index still lists it: take it out, as every command that changes
	// a folder keeps its index (F81; phase 9 review M1), so the runbook ends with verify passing.
	if err := refreshIndexes(io, repo, []string{rel}, nil); err != nil {
		return report(io, Failed("%s was written, but the secrets index was not updated: %v; run mintmark index", out, err))
	}
	return ClosingVerify(io, repo, true)
}

// openBase opens the base an operator command reads its trust and history from (--base, default
// refs/heads/main) and, without touching the network, warns when that local branch is not the
// same commit as its last-fetched remote copy (phase 8 re-review J1, the operator's choice): a
// local main that a stray merge or pull moved, or one that is just behind. It never blocks.
func openBase(io *IO, repo, base string) (*gitread.Commit, error) {
	if base == "" {
		base = "refs/heads/main"
	}
	commit, err := gitread.Open(repo, base)
	if err != nil {
		return nil, CannotRun("%v", err)
	}
	if d, ok, err := commit.RemoteDrift(); err == nil && ok {
		fetched, fetch := "", ""
		if strings.HasPrefix(d.Remote, "refs/remotes/") {
			fetched, fetch = ", as last fetched", "git fetch, then "
		}
		branch := strings.TrimPrefix(d.Local, "refs/heads/")
		fmt.Fprintf(io.Stderr, "warning: the base %s is not the same commit as %s%s (%d commit(s)\n"+
			"only here, %d only there). This command trusts %s as it is here. Unless you meant that,\n"+
			"run %sgit status on %s: if %s only lacks newer commits, git pull --ff-only; if it has\n"+
			"commits of its own, find where they came from before going on, or pass --base %s.\n",
			d.Local, d.Remote, fetched, d.Ahead, d.Behind, d.Local, fetch, branch, branch, d.Remote)
	}
	return commit, nil
}
