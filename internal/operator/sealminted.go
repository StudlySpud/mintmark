package operator

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/seal"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/sshsig"
	"github.com/StudlySpud/mintmark/internal/verify"
)

// SealMintedOptions are mintmark seal --minted's.
type SealMintedOptions struct {
	Repo, Key, OperatorSigners string
	// ConfirmSHA256 is the content hash the operator checked against a record from before the
	// minter's key may have been copied; it is the confirmation. "" to be asked on a terminal.
	ConfirmSHA256 string
	// Since is when the minter's key may have been copied: a receipt first committed on or after
	// it may be the copied key's work and is refused (phase 8 review J1, the operator's choice B).
	Since   time.Time
	Confirm ConfirmOptions
	File    string
}

// committedMinter checks rc's signature against the minter keys in .mintmark/allowed_signers as
// committed at HEAD, ignoring valid-before (phase 8 review M2): the copied key is still the key
// that signed the genuine receipts, and checking HEAD lets the operator remove its line in the
// working tree first. A receipt no minter key ever signed is a forgery, not the minter's, and is
// never vouched for.
func committedMinter(repo string, rc *receipt.Receipt) (*sshsig.Signer, error) {
	commit, err := gitread.Open(repo, "HEAD")
	if err != nil {
		return nil, CannotRun("%v", err)
	}
	data, ok, err := commit.Read(verify.DefaultAllowedSigners, sshsig.MaxAllowedSignersSize)
	switch {
	case err != nil:
		return nil, CannotRun("reading %s at HEAD: %v", verify.DefaultAllowedSigners, err)
	case !ok:
		return nil, Failed("%s is not committed at HEAD, so no minter key can show this receipt is the\nminter's. Nothing was written.", verify.DefaultAllowedSigners)
	}
	ss, err := sshsig.ParseAllowedSigners(data)
	if err != nil {
		return nil, Failed("%s at HEAD: %v. Nothing was written.", verify.DefaultAllowedSigners, err)
	}
	for i := range ss {
		ss[i].ValidBefore = time.Time{}
	}
	sig, err := sshsig.ParseSignature(rc.Signature)
	if err == nil {
		var s *sshsig.Signer
		if s, err = sshsig.Verify(rc.Manifest, sig, receipt.Version, rc.MintedBy, rc.MintedAt, ss); err == nil {
			return s, nil
		}
	}
	return nil, Failed("its receipt is not signed by a minter key in %s as committed at HEAD (%v).\n"+
		"A minted-file seal vouches only for a receipt a minter really signed, with the key that may have\n"+
		"been copied: this one no minter key made, so it is not the minter's. Nothing was written.", verify.DefaultAllowedSigners, err)
}

// firstCommitted finds the commit, in HEAD's history, that first added this exact receipt, and
// refuses one first committed on or after since, when the copied key could have made it (phase 8
// review J1). The refusal names the ways forward.
func firstCommitted(repo, rel string, rdata []byte, since time.Time) (gitread.Introduced, error) {
	commit, err := gitread.Open(repo, "HEAD")
	if err != nil {
		return gitread.Introduced{}, CannotRun("%v", err)
	}
	in, ok, err := commit.FirstWith(rdata)
	if err != nil {
		return in, CannotRun("looking up %s.mint in Git history: %v", rel, err)
	}
	s := since.UTC().Format(receipt.TimeLayout)
	ways := fmt.Sprintf("Ways forward, in order:\n"+
		"  1. Find a version from before %s in Git (git log -p -- %s.mint) and restore that file and\n"+
		"     receipt with a mintmark accept approval for the rollback; merge it, then vouch for it.\n"+
		"  2. Check a host's ledger (mintmark ledger show on the host): the content hash it deployed tells\n"+
		"     you which version is live, and so which one to restore.\n"+
		"  3. Last resort: rotate the secret for real with mintmark mint --replace (a forbidden one needs\n"+
		"     an approval), and update what it protects.\n"+
		"Runbook: docs/operator-guide.md, \"Replacing the minter's signing key\". Nothing was written.", s, rel)
	switch {
	case !ok:
		return in, Failed("%s.mint is not in Git history at HEAD: nothing shows it existed before %s, when the\n"+
			"minter's key may have been copied.\n%s", rel, s, ways)
	case !in.Committed.Before(since):
		return in, Failed("%s.mint first appeared in commit %s on %s (by %s), on or after %s, when\n"+
			"the minter's key may have been copied: the copied key could have made it, so it is not vouched for.\n%s",
			rel, in.Commit[:min(12, len(in.Commit))], in.Committed.Format(receipt.TimeLayout), in.Author, s, ways)
	}
	return in, nil
}

// SealMinted replaces a minted file's receipt with the operator's minted-file seal, keeping the
// receipt's host, name, service, rotation and time (contracts/minted-file-seal.md, research R11,
// issue #28). It is for a minter signing key that may have been copied: the receipt's signature
// then proves nothing, so the operator vouches for the file instead, after comparing its content
// hash with a record made before the copy. The receipt's signature proves little on its own: that is the
// point; but it must verify against a minter key committed at HEAD, valid-before ignored, so a
// forged receipt is never vouched for (phase 8 review M2). Decrypts nothing.
func SealMinted(io *IO, o SealMintedOptions) int {
	repo, err := Repo(o.Repo)
	if err != nil {
		return report(io, err)
	}
	abs, err := filepath.Abs(repo)
	if err == nil {
		abs, err = filepath.EvalSymlinks(abs)
	}
	if err != nil {
		return report(io, CannotRun("cannot resolve %s", repo))
	}
	rel, err := repoRel(abs, o.File)
	if err != nil {
		return report(io, err)
	}
	if b := path.Base(rel); b != ".env.sops" && !strings.HasSuffix(b, ".env.sops") {
		return report(io, CannotRun("%s is not a minted file: only dotenv files named *.env.sops are minted. Nothing was written.", rel))
	}
	if !exists(repo, rel+".mint") {
		if data, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)) + ".seal"); err == nil && seal.IsMinted(data) {
			return report(io, Failed("%s has no receipt: it already has a minted-file seal. Nothing was written.", rel))
		}
		return report(io, Failed("%s has no receipt (%s.mint): a minted-file seal replaces one, and keeps what it says.\nNothing was written.", rel, path.Base(rel)))
	}
	file := filepath.Join(repo, filepath.FromSlash(rel))
	rdata, err := readBounded(file + ".mint")
	if err != nil {
		return report(io, CannotRun("%s.mint: %v", rel, err))
	}
	rc, err := receipt.Parse(rdata)
	if err != nil {
		return report(io, Failed("%s.mint is not a valid receipt: %v. Nothing was written.", rel, err))
	}
	signer, err := committedMinter(repo, rc)
	if err != nil {
		return report(io, err)
	}
	in, err := firstCommitted(repo, rel, rdata, o.Since)
	if err != nil {
		return report(io, err)
	}
	data, err := readBounded(file)
	if err != nil {
		return report(io, CannotRun("%s: %v", rel, err))
	}
	f, err := sopsfile.Parse(rel, data)
	if err != nil {
		return report(io, Failed("%s: %v. Nothing was written.", rel, describe(err)))
	}
	hash := f.ContentHash

	fmt.Fprintf(io.Stdout, "minted-file seal for %s minted for %s (service %s, rotation: %s, minted by %s at %s)\n",
		rc.Name, rc.MintedFor, rc.Service, rc.Rotation, rc.MintedBy, rc.MintedAt.UTC().Format(receipt.TimeLayout))
	fmt.Fprintf(io.Stdout, "  receipt signed by %s, key %s: the key that may have been copied\n",
		rc.MintedBy, sshsig.Fingerprint(signer.PublicKey))
	fmt.Fprintf(io.Stdout, "  receipt first committed in %s on %s by %s, before %s\n", in.Commit[:min(12, len(in.Commit))],
		in.Committed.Format(receipt.TimeLayout), in.Author, o.Since.UTC().Format(receipt.TimeLayout))
	fmt.Fprintf(io.Stdout, "  the file's content hash:       %s\n", hash)
	fmt.Fprintf(io.Stdout, "  its receipt's content_sha256:  %s\n", rc.ContentSHA256)
	if hash != rc.ContentSHA256 {
		return report(io, Failed("%s does not match its receipt: the file was changed after it was minted, so there is\nnothing here to vouch for. Nothing was written.", rel))
	}
	fmt.Fprintf(io.Stdout, "Compare this hash with a record from before the minter's key may have been copied: the\n"+
		"receipt in Git history (git log -p -- %s.mint) or a host's ledger (mintmark ledger show).\n"+
		"The seal keeps the receipt's host, name and rotation: a forbidden secret stays forbidden.\n", rel)

	switch {
	case o.ConfirmSHA256 != "" && o.ConfirmSHA256 != hash:
		return report(io, Failed("--confirm-sha256 %s is not the file's content hash %s. Nothing was written.", o.ConfirmSHA256, hash))
	case o.ConfirmSHA256 == "" && o.Confirm.Yes:
		return report(io, CannotRun("--yes needs --confirm-sha256 <hash>: the hash you checked is what you confirm. Nothing was written."))
	case o.ConfirmSHA256 == "" && !o.Confirm.DryRun && !io.IsTerminal():
		return report(io, CannotRun("No terminal to ask on: give --confirm-sha256 <hash> once you have checked the hash. Nothing was written."))
	}

	op, err := loadOperator(io, repo, o.Key, o.OperatorSigners)
	if err != nil {
		return report(io, err)
	}
	var plan Plan
	plan.Add("seal", rel, "minted-file seal, signed as "+op.name)
	plan.Add("remove", rel+".mint", "replaced by the seal")
	if proceed, code := Confirm(io, &plan, ConfirmOptions{Yes: o.ConfirmSHA256 != "", DryRun: o.Confirm.DryRun}); !proceed {
		return code
	}
	m := seal.EmitMinted(seal.FromReceipt(rc, rdata, op.name, time.Now().UTC().Truncate(time.Second)))
	sig, err := op.signVerified(seal.MintedNamespace, m)
	if err != nil {
		return report(io, Failed("%s: %v; nothing was written", rel, err))
	}
	// The seal first: if the run stops here, the file has both, verify says so, and running
	// seal --minted again finishes the job.
	if err := signers.WriteAtomic(file+".seal", seal.Assemble(m, sig), 0o644); err != nil {
		return report(io, Failed("writing %s.seal: %v", rel, err))
	}
	if err := os.Remove(file + ".mint"); err != nil {
		return report(io, Failed("%s.seal was written, but %s.mint could not be removed: %v. Remove it.", rel, rel, err))
	}
	fmt.Fprintf(io.Stdout, "wrote %s.seal\nremoved %s.mint\n", rel, rel)
	return ClosingVerify(io, repo, true)
}
