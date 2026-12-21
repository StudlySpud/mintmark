package verify

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/StudlySpud/mintmark/internal/deletion"
	"github.com/StudlySpud/mintmark/internal/repopath"
	"path"
	"slices"
	"strings"

	"github.com/StudlySpud/mintmark/internal/approval"
	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/index"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/recipient"
	"github.com/StudlySpud/mintmark/internal/seal"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

const (
	receiptSuffix = ".mint"
	sealSuffix    = ".seal"
	acceptSuffix  = ".accept"
	dotenvSuffix  = ".env.sops"
)

const lineEndingsHint = `Git probably converted the line endings when it checked the file out (core.autocrlf).
Add these lines to .gitattributes so Git never converts secret files, receipts and trust files:
  *.env.sops -text
  .env.sops -text
  *.mint -text
  *.seal -text
  *.accept -text
  *.delete -text
  *.sops.yaml -text
  *.sops.json -text
  mintmark.index -text
  *.sig -text
  .mintmark/** -text
then check the files out again.`

// checker runs the checks over one tree.
type checker struct {
	tree         *tree
	signedTrust  []string // trust files accepted under F59's signed exception
	trustChecked bool     // the trust-file check ran to the end and passed
	scope        []string // empty: everything
	rules        *sopsrules.Rules
	signers      []sshsig.Signer
	opSigners    []sshsig.Signer // the operator's keys; nil when the operator check is skipped
	opCheck      string
	allowClassic bool
	base         *tree           // the base commit's files, with --base; nil otherwise
	baseCommit   *gitread.Commit // the base commit, with --base
	baseRef      string          // --base as given
	repository   string          // --repository: the policy must name it; "" when not given

	receipts    map[string]*receipt.Receipt // by receipt path
	files       map[string]*sopsfile.File   // minted dotenv secret files, by path
	seals       map[string]*seal.Seal       // by seal path
	mintedSeals map[string]*seal.Minted     // minted-file seals, by seal path (#28)
	// vouched maps the receipt path a minted-file seal stands in for to that seal: c.receipts
	// holds its receipt fields there, so the checks of minted secrets apply to it unchanged.
	vouched     map[string]*seal.Minted
	approvals   map[string]*approval.Approval // by approval path
	deletions   map[string]*deletion.Approval // deletion approvals, by path
	sealed      map[string]*sealedFile        // sealed files, by path
	counts      Counts
	changes     []Change // with --base, once rotation has compared
	rotationRan bool     // the rotation check ran: --base was given and every earlier check passed

	policy *policyFile // the policy check 8 checks; nil when there is none
	// checkedPolicy is that policy once check 8 has verified its signature, its policy check
	// and F86; nil otherwise. Check 4 holds files at a host's paths to the host's recipients.
	checkedPolicy *policy.Policy
	baseRules     *sopsrules.Rules // the base's .sops.yaml when a signed change replaced it, for F82's hint
	signedBy      []SignedBy
	warnings      []string
}

func fail(check, p, format string, a ...any) *Failure {
	return &Failure{Check: check, Path: p, Message: fmt.Sprintf(format, a...)}
}

// inScope reports whether p is under one of the path arguments (research R9). A secret file and
// its receipt are one unit: naming either one brings both into scope, so that naming a single
// file checks it against its receipt.
func (c *checker) inScope(p string) bool {
	if len(c.scope) == 0 {
		return true
	}
	under := func(p string) bool {
		for _, s := range c.scope {
			if s == "." || p == s || strings.HasPrefix(p, s+"/") {
				return true
			}
		}
		return false
	}
	for _, s := range []string{receiptSuffix, sealSuffix, acceptSuffix} {
		if strings.HasSuffix(p, s) {
			return under(p) || under(strings.TrimSuffix(p, s))
		}
	}
	return under(p) || under(p+receiptSuffix) || under(p+sealSuffix) || under(p+acceptSuffix)
}

// sealedFile is a sealed secret file as parsed: a dotenv file strictly (with encrypted comment
// lines allowed), any other format through its SOPS metadata (FR-017, research R7, R8).
type sealedFile struct {
	dotenv *sopsfile.File
	meta   *sopsfile.Meta
}

func (s *sealedFile) contentHash() string {
	if s.dotenv != nil {
		return s.dotenv.ContentHash
	}
	return s.meta.ContentHash
}

func (s *sealedFile) recipientSet() []string {
	if s.dotenv != nil {
		return s.dotenv.RecipientSet
	}
	return s.meta.RecipientSet
}

// isDotenvName reports whether a file's name makes it dotenv, as sops decides (research R8).
func isDotenvName(p string) bool {
	return sopsfile.FormatFor(p) == sopsfile.FormatDotenv
}

// isDotenvSecret reports whether e is a dotenv secret file: a SOPS dotenv file named
// .env.sops or *.env.sops (research R9).
func isDotenvSecret(e *entry) bool {
	return e.format == sopsfile.Dotenv && (path.Base(e.path) == dotenvSuffix || strings.HasSuffix(e.path, dotenvSuffix))
}

// guarded names are files that must be regular files, never symlinks (research R9).
func guarded(p string) bool {
	base := path.Base(p)
	for _, s := range []string{".sops", receiptSuffix, sealSuffix, acceptSuffix} {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	return base == ".env" || base == index.FileName || p == ".sops.yaml" || strings.HasPrefix(p, ".mintmark/")
}

func (c *checker) run() *Failure {
	for _, p := range c.tree.paths {
		e := c.tree.get(p)
		switch {
		case e == nil || !c.inScope(p):
		case strings.HasSuffix(p, receiptSuffix):
			c.counts.Receipts++
		case strings.HasSuffix(p, sealSuffix):
			c.counts.Seals++
		case strings.HasSuffix(p, acceptSuffix):
			c.counts.Approvals++
		case e.format != sopsfile.NotSOPS:
			c.counts.SecretFiles++
		}
	}
	for _, check := range []func() *Failure{
		c.checkEnvPlaintext,
		func() *Failure {
			f := c.checkTrustFiles()
			c.trustChecked = f == nil
			return f
		},
		c.checkOperatorSignatures,
		c.checkLineEndings,
		c.checkPairing,
		c.checkReceipts,
		c.checkSeals,
		c.checkApprovals,
		c.checkDeletions,
		c.checkSignatures,
		c.checkParse,
		c.checkContentHash,
		c.checkRecipients,
		c.checkNames,
		c.checkDuplicates,
		c.checkIndex,
		c.checkRotation,
	} {
		if f := check(); f != nil {
			return f
		}
	}
	return nil
}

// env-plaintext: no plain-text .env anywhere in the repository (section 8, item 4). Not
// narrowed by path arguments.
func (c *checker) checkEnvPlaintext() *Failure {
	for _, p := range c.tree.paths {
		e := c.tree.files[p]
		if path.Base(p) != ".env" {
			continue
		}
		if e.symlink {
			return fail(CheckEnvPlaintext, p, "is a symbolic link; a .env file must be a regular, SOPS-encrypted file")
		}
		if e.format == sopsfile.NotSOPS {
			return fail(CheckEnvPlaintext, p, "is a plain-text .env file. Secrets must never be committed unencrypted:\nremove it from the repository (and treat any secret it held as exposed).")
		}
	}
	return nil
}

// line-endings: no CR in a secret file or receipt (F14 check 10, F60).
func (c *checker) checkLineEndings() *Failure {
	for _, p := range c.tree.paths {
		e := c.tree.get(p)
		if e == nil || !c.inScope(p) || (e.format == sopsfile.NotSOPS && !lineChecked(p)) {
			continue
		}
		if i := bytes.IndexByte(e.data, '\r'); i >= 0 {
			f := fail(CheckLineEndings, p, "contains a carriage return (CR) on line %d. Secret files and receipts are hashed\nbyte for byte, so this file no longer matches what was minted.",
				bytes.Count(e.data[:i], []byte("\n"))+1)
			f.Hint = lineEndingsHint
			return f
		}
	}
	return nil
}

// pairing: every SOPS file has exactly one receipt and every receipt its file (F14 check 1).
func (c *checker) checkPairing() *Failure {
	for _, p := range c.tree.paths {
		if !c.inScope(p) {
			continue
		}
		e := c.tree.files[p]
		base := path.Base(p)
		switch {
		case e.symlink:
			if guarded(p) {
				return fail(CheckPairing, p, "is a symbolic link. Secret files, receipts and trust files must be regular files,\nso that the verifier checks the bytes Git stores.")
			}
		case strings.HasSuffix(base, acceptSuffix):
			secret := strings.TrimSuffix(p, acceptSuffix)
			if s := c.tree.get(secret); s == nil || s.format == sopsfile.NotSOPS {
				return fail(CheckPairing, p, "is an approval with no SOPS-encrypted file beside it (%s). Remove the approval, or\nrestore the file it approves.", secret)
			}
		case strings.HasSuffix(base, sealSuffix):
			secret := strings.TrimSuffix(p, sealSuffix)
			s := c.tree.get(secret)
			if s == nil || s.format == sopsfile.NotSOPS {
				return fail(CheckPairing, p, "is a seal with no SOPS-encrypted file beside it (%s). Remove the seal, or restore\nthe file it seals.", secret)
			}
			if seal.IsMinted(e.data) && !isDotenvSecret(s) {
				return fail(CheckPairing, p, "is a minted-file seal, but %s is not a minted dotenv file (*.env.sops). Only a file\nthat had a receipt is vouched for this way: seal a hand-written file with mintmark seal.", secret)
			}
		case strings.HasSuffix(base, receiptSuffix):
			secret := strings.TrimSuffix(p, receiptSuffix)
			s := c.tree.get(secret)
			if s == nil || s.format == sopsfile.NotSOPS {
				return fail(CheckPairing, p, "is a receipt with no SOPS-encrypted file beside it (%s)", secret)
			}
			if !isDotenvSecret(s) {
				return fail(CheckPairing, secret, "has a receipt, but only dotenv files named *.env.sops are minted. A file written\nby hand needs a seal instead: remove %s and run mintmark seal on the file.", path.Base(p))
			}
		case e.format != sopsfile.NotSOPS:
			minted, sealed := c.tree.get(p+receiptSuffix) != nil, c.tree.get(p+sealSuffix) != nil
			switch {
			case minted && sealed:
				return fail(CheckPairing, p, "has both a receipt and a seal. A file is either minted or written by hand, never\nboth: remove the one that does not apply.")
			case !minted && !sealed:
				return fail(CheckPairing, p, "is a SOPS-encrypted file with neither a receipt nor a seal. A minted file comes with\nits receipt; a file written by hand must be sealed by the operator: check it is meant to be\nhere, then run mintmark seal %s.", repopath.ShellQuote(p))
			}
		case strings.HasSuffix(base, ".sops"):
			return fail(CheckPairing, p, "is named like a SOPS file but is not SOPS-encrypted")
		}
	}
	return nil
}

// receipt: every receipt parses strictly (F11, F13).
func (c *checker) checkReceipts() *Failure {
	c.receipts = map[string]*receipt.Receipt{}
	for _, p := range c.tree.paths {
		if !c.inScope(p) || !strings.HasSuffix(p, receiptSuffix) {
			continue
		}
		e := c.tree.get(p)
		if e == nil {
			continue
		}
		rc, err := receipt.Parse(e.data)
		if err != nil {
			return fail(CheckReceipt, p, "is not a valid %s receipt: %v", receipt.Version, err)
		}
		c.receipts[p] = rc
	}
	return nil
}

// lineChecked names the files besides SOPS files whose bytes are hashed or signed, so must hold
// no CR (F14 check 10): receipts, seals, approvals, the policy and the two detached signatures.
func lineChecked(p string) bool {
	for _, s := range []string{receiptSuffix, sealSuffix, acceptSuffix} {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	return p == ".mintmark/policy.yaml" || p == ".mintmark/policy.yaml.sig" || p == ".sops.yaml.sig" || path.Base(p) == index.FileName
}

// index: every secrets index lists exactly the secret files under its folder, with their
// current content hashes, and no index's folder holds another (F14 check 11, F81, contract
// index-format.md). An index is checked when it, or anything under its folder, is in scope. A
// folder with secret files and no index is not a failure.
func (c *checker) checkIndex() *Failure {
	var indexes []string
	var files []index.File
	for _, p := range c.tree.paths {
		e := c.tree.get(p)
		switch {
		case e == nil:
		case path.Base(p) == index.FileName:
			indexes = append(indexes, p)
		case e.format != sopsfile.NotSOPS:
			files = append(files, index.File{Path: p, Data: e.data})
		}
	}
	if f := c.deletedIndex(files, indexes); f != nil {
		return f
	}
	if inner, outer := index.Nested(indexes); inner != "" {
		return fail(CheckIndex, inner, "is inside the folder of %s: a secret file must belong to one index only.\nRemove one of them, then run mintmark index.", outer)
	}
	for _, ix := range indexes {
		if !c.indexInScope(ix) {
			continue
		}
		fix := "Run mintmark index " + displayDir(index.Dir(ix)) + " to rewrite it from the files, then commit it."
		want, err := index.Build(index.Dir(ix), files)
		var pe *index.PathError
		if errors.As(err, &pe) {
			return fail(CheckIndex, pe.Path, "has a path that holds a space, a backslash, a control character or a non-ASCII\ncharacter, which the secrets index %s cannot list. Rename it using letters, digits\nand . _ - /, then run mintmark index %s.", ix, displayDir(index.Dir(ix)))
		}
		if err != nil {
			return fail(CheckIndex, ix, "a file it should list could not be hashed: %v", err)
		}
		have, err := index.Parse(c.tree.get(ix).data)
		if err != nil {
			f := fail(CheckIndex, ix, "%v.", err)
			f.Hint = fix
			return f
		}
		if probs := index.Diff(want, have); len(probs) > 0 {
			f := fail(CheckIndex, ix, "does not match its folder:\n  %s", strings.Join(probs, "\n  "))
			f.Hint = fix
			return f
		}
	}
	return nil
}

// deletedIndex: with --base, an index the base has that the change deletes while its folder
// still holds a secret file no other index lists fails, since the deploy tool watching it would
// stop hearing of changes (F81). Removing an index with every secret file under it, or moving it
// to another folder level where an index in the change lists them all, passes.
func (c *checker) deletedIndex(files []index.File, indexes []string) *Failure {
	if c.base == nil {
		return nil
	}
	for _, ix := range c.base.paths {
		if path.Base(ix) != index.FileName || c.tree.files[ix] != nil || !c.indexInScope(ix) {
			continue
		}
		d := index.Dir(ix)
		for _, f := range files {
			if (d == "" || strings.HasPrefix(f.Path, d+"/")) && index.Owner(f.Path, indexes) == "" {
				return fail(CheckIndex, ix, "is in %s but this change deletes it, while its folder still holds secret files that\nno other index lists, such as %s. The deploy tool that watches it would stop redeploying\nwhen a secret changes. Restore it, or run mintmark index %s, then commit it. To\nretire the folder, remove its secret files with it. To move the index to another folder\nlevel, add the new one in the same change, and point the deploy tool at its new path.", c.baseRef, f.Path, displayDir(d))
			}
		}
	}
	return nil
}

// indexInScope reports whether the index at ix, or anything under its folder, is in scope.
func (c *checker) indexInScope(ix string) bool {
	if len(c.scope) == 0 || c.inScope(ix) {
		return true
	}
	d := index.Dir(ix)
	for _, s := range c.scope {
		if d == "" || s == d || strings.HasPrefix(s, d+"/") {
			return true
		}
	}
	return false
}

// displayDir is a folder for a command line: "." for the root.
func displayDir(d string) string {
	if d == "" {
		return "."
	}
	return repopath.ShellQuote(d)
}

// seal: every seal parses strictly, and has names exactly when it seals a dotenv file (F72,
// N3, FR-016).
func (c *checker) checkSeals() *Failure {
	c.seals, c.mintedSeals, c.vouched = map[string]*seal.Seal{}, map[string]*seal.Minted{}, map[string]*seal.Minted{}
	for _, p := range c.tree.paths {
		if !c.inScope(p) || !strings.HasSuffix(p, sealSuffix) {
			continue
		}
		e := c.tree.get(p)
		if e == nil {
			continue
		}
		if seal.IsMinted(e.data) {
			m, err := seal.ParseMinted(e.data)
			if err != nil {
				return fail(CheckSeal, p, "is not a valid %s seal: %v. Vouch for the file again with mintmark seal --minted.", seal.MintedVersion, err)
			}
			rp := strings.TrimSuffix(p, sealSuffix) + receiptSuffix
			c.mintedSeals[p], c.vouched[rp] = m, m
			c.receipts[rp] = &receipt.Receipt{Fields: m.Receipt()}
			continue
		}
		s, err := seal.Parse(e.data)
		if err != nil {
			return fail(CheckSeal, p, "is not a valid %s seal: %v. Seal the file again with mintmark seal.", seal.Version, err)
		}
		if err := s.CheckFormat(isDotenvName(strings.TrimSuffix(p, sealSuffix))); err != nil {
			return fail(CheckSeal, p, "%v. Seal the file again with mintmark seal.", err)
		}
		c.seals[p] = s
	}
	return nil
}

// signature: signed for mintmark/v1 by an allowed key whose entry lists minted_by, valid at
// minted_at (F14 check 2, F84); seals for mintmark-seal/v1 by an operator key whose entry lists
// sealed_by, valid at sealed_at (F70, F85, FR-018).
func (c *checker) checkSignatures() *Failure {
	if f := c.checkReceiptSignatures(); f != nil {
		return f
	}
	for _, p := range sortedKeys(c.seals) {
		s := c.seals[p]
		if c.opSigners == nil {
			return fail(CheckSignature, p, "cannot be trusted: there are no operator signers (.mintmark/operator_signers, or\n--operator-signers), so no operator key can vouch for a seal. Add the operator's key.")
		}
		sig, err := sshsig.ParseSignature(s.Signature)
		if err != nil {
			return fail(CheckSignature, p, "%v", err)
		}
		if _, err := sshsig.VerifyWith(s.Manifest, sig, sshsig.Options{Namespace: seal.Namespace, Principal: s.SealedBy,
			KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: s.SealedAt}, c.opSigners); err != nil {
			return fail(CheckSignature, p, "%v.\nOnly seals signed by an operator key in the operator signers, under that operator's own\nname, are accepted: never the minter's key. Seal the file again with a trusted operator key.", err)
		}
	}
	for _, p := range sortedKeys(c.mintedSeals) {
		m := c.mintedSeals[p]
		if c.opSigners == nil {
			return fail(CheckSignature, p, "cannot be trusted: there are no operator signers (.mintmark/operator_signers, or\n--operator-signers), so no operator key can vouch for a minted file. Add the operator's key.")
		}
		sig, err := sshsig.ParseSignature(m.Signature)
		if err != nil {
			return fail(CheckSignature, p, "%v", err)
		}
		if _, err := sshsig.VerifyWith(m.Manifest, sig, sshsig.Options{Namespace: seal.MintedNamespace, Principal: m.SealedBy,
			KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: m.SealedAt}, c.opSigners); err != nil {
			return fail(CheckSignature, p, "%v.\nOnly minted-file seals signed by an operator key in the operator signers (the base's, with\n--base), under that operator's own name, are accepted: never the minter's key. Vouch for the\nfile again with mintmark seal --minted and a trusted operator key.", err)
		}
	}
	for _, p := range sortedKeys(c.deletions) {
		d := c.deletions[p]
		if c.opSigners == nil {
			return fail(CheckSignature, p, "cannot be trusted: there are no operator signers (.mintmark/operator_signers, or\n--operator-signers), so no operator key can vouch for a deletion approval. Add the operator's key.")
		}
		sig, err := sshsig.ParseSignature(d.Signature)
		if err != nil {
			return fail(CheckSignature, p, "%v", err)
		}
		if _, err := sshsig.VerifyWith(d.Manifest, sig, sshsig.Options{Namespace: deletion.Namespace, Principal: d.AcceptedBy,
			KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: d.AcceptedAt}, c.opSigners); err != nil {
			return fail(CheckSignature, p, "%v.\nOnly deletion approvals signed by an operator key in the operator signers (the base's, with\n--base), under that operator's own name, are accepted. Approve the deletion again with mintmark accept.", err)
		}
	}
	for _, p := range sortedKeys(c.approvals) {
		a := c.approvals[p]
		if c.opSigners == nil {
			return fail(CheckSignature, p, "cannot be trusted: there are no operator signers (.mintmark/operator_signers, or\n--operator-signers), so no operator key can vouch for an approval. Add the operator's key.")
		}
		sig, err := sshsig.ParseSignature(a.Signature)
		if err != nil {
			return fail(CheckSignature, p, "%v", err)
		}
		if _, err := sshsig.VerifyWith(a.Manifest, sig, sshsig.Options{Namespace: approval.Namespace, Principal: a.AcceptedBy,
			KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: a.AcceptedAt}, c.opSigners); err != nil {
			return fail(CheckSignature, p, "%v.\nOnly approvals signed by an operator key in the operator signers (the base's, with --base),\nunder that operator's own name, are accepted. Approve the change again with mintmark accept.", err)
		}
	}
	return nil
}

// approval: every approval parses strictly, and its identity form fits its file: path, equal to
// the file's own, beside a sealed file; minted_for and name beside a minted one (F83, FR-021).
// Not narrowed by path arguments, since rotation is not.
func (c *checker) checkApprovals() *Failure {
	c.approvals = map[string]*approval.Approval{}
	for _, p := range c.tree.paths {
		e := c.tree.get(p)
		if e == nil || !strings.HasSuffix(p, acceptSuffix) {
			continue
		}
		secret := strings.TrimSuffix(p, acceptSuffix)
		if s := c.tree.get(secret); s == nil || s.format == sopsfile.NotSOPS {
			return fail(CheckPairing, p, "is an approval with no SOPS-encrypted file beside it (%s). Remove the approval, or\nrestore the file it approves.", secret)
		}
		a, err := approval.Parse(e.data)
		if err != nil {
			return fail(CheckApproval, p, "is not a valid %s approval: %v. Approve the change again with mintmark accept.", approval.Version, err)
		}
		se := c.tree.get(secret + sealSuffix)
		// A minted-file seal stands for a receipt: its secret is approved as a minted one (F83).
		vouched := se != nil && seal.IsMinted(se.data)
		sealed, minted := se != nil && !vouched, c.tree.get(secret+receiptSuffix) != nil || vouched
		switch {
		case !sealed && !minted:
			return fail(CheckPairing, p, "is an approval beside %s, which has neither a receipt nor a seal. Seal the file, or\nrestore its receipt, then approve the change again with mintmark accept.", secret)
		case sealed && !a.Sealed():
			return fail(CheckApproval, p, "names a minted secret (minted_for, name), but %s is sealed: an approval for a\nsealed file names it by path: %s. Approve the change again with mintmark accept.", secret, secret)
		case !sealed && a.Sealed():
			return fail(CheckApproval, p, "names a sealed file by path, but %s has a receipt: an approval for a minted secret\nnames its minted_for and name. Approve the change again with mintmark accept.", secret)
		case a.Sealed() && a.Path != secret:
			return fail(CheckApproval, p, "names path %s, but it is beside %s. An approval sits beside the file it\napproves. Approve the change again with mintmark accept.", a.Path, secret)
		}
		c.approvals[p] = a
	}
	return nil
}

// deletion: every deletion approval parses strictly and sits at the path its fields derive,
// .mintmark/deleted/<minted_for>/<NAME>.delete; that folder holds nothing else, and no .delete
// file lies anywhere else (deletion-approval.md, check 1). Not narrowed by path arguments.
func (c *checker) checkDeletions() *Failure {
	c.deletions = map[string]*deletion.Approval{}
	for _, p := range c.tree.paths {
		inDir := strings.HasPrefix(p, deletion.Dir+"/")
		if !inDir && !strings.HasSuffix(p, deletion.Suffix) {
			continue
		}
		e := c.tree.get(p)
		if e == nil {
			return fail(CheckDeletion, p, "is a symbolic link where a deletion approval belongs. Replace it with the approval itself.")
		}
		d, err := deletion.Parse(e.data)
		if err != nil {
			return fail(CheckDeletion, p, "is not a valid %s deletion approval: %v. Approve the deletion again with\nmintmark accept.", deletion.Version, err)
		}
		if !d.CheckPath(p) {
			return fail(CheckDeletion, p, "is a deletion approval for %s of %s, which belongs at %s. Deletion\napprovals live in one folder, named by what they delete: move it there.",
				d.Name, d.MintedFor, deletion.PathFor(d.MintedFor, d.Name))
		}
		c.deletions[p] = d
	}
	return nil
}

func (c *checker) checkReceiptSignatures() *Failure {
	for _, p := range sortedKeys(c.receipts) {
		rc := c.receipts[p]
		if c.vouched[p] != nil { // a minted-file seal, checked against the operator keys
			continue
		}
		sig, err := sshsig.ParseSignature(rc.Signature)
		if err != nil {
			return fail(CheckSignature, p, "%v", err)
		}
		if _, err := sshsig.Verify(rc.Manifest, sig, receipt.Version, rc.MintedBy, rc.MintedAt, c.signers); err != nil {
			return fail(CheckSignature, p, "%v.\nOnly receipts signed by a minter listed in allowed_signers, under its own name, are accepted.", err)
		}
	}
	return nil
}

// parse: every dotenv secret file parses strictly (F14 check 5, F65).
func (c *checker) checkParse() *Failure {
	c.files = map[string]*sopsfile.File{}
	for _, p := range sortedKeys(c.receipts) {
		secret := strings.TrimSuffix(p, receiptSuffix)
		f, err := sopsfile.Parse(secret, c.tree.get(secret).data)
		if err != nil {
			var e *sopsfile.Error
			if errors.As(err, &e) {
				where := ""
				if e.Line > 0 {
					where = fmt.Sprintf("line %d: ", e.Line)
				}
				out := fail(e.Check, secret, "%s%s", where, e.Msg)
				if e.Check == sopsfile.CheckLineEndings {
					out.Hint = lineEndingsHint
				}
				return out
			}
			return fail(CheckParse, secret, "%v", err)
		}
		c.files[secret] = f
	}
	c.sealed = map[string]*sealedFile{}
	for _, p := range sortedKeys(c.seals) {
		secret := strings.TrimSuffix(p, sealSuffix)
		e := c.tree.get(secret)
		var sf sealedFile
		var err error
		if isDotenvName(secret) {
			if e.format != sopsfile.Dotenv {
				return fail(CheckParse, secret, "is named as a dotenv file but is not a SOPS dotenv file")
			}
			sf.dotenv, err = sopsfile.ParseSealed(secret, e.data)
		} else {
			sf.meta, err = sopsfile.Metadata(secret, e.data)
		}
		if err != nil {
			var se *sopsfile.Error
			if errors.As(err, &se) {
				where := ""
				if se.Line > 0 {
					where = fmt.Sprintf("line %d: ", se.Line)
				}
				out := fail(se.Check, secret, "%s%s", where, se.Msg)
				if se.Check == sopsfile.CheckLineEndings {
					out.Hint = lineEndingsHint
				}
				return out
			}
			return fail(CheckParse, secret, "%v", err)
		}
		c.sealed[secret] = &sf
	}
	return nil
}

// content-hash: the file's content hash equals its receipt's (F14 check 3).
func (c *checker) checkContentHash() *Failure {
	for _, p := range sortedKeys(c.files) {
		got, want := c.files[p].ContentHash, c.receipts[p+receiptSuffix].ContentSHA256
		if got != want && c.vouched[p+receiptSuffix] != nil {
			return fail(CheckContentHash, p, "does not match its minted-file seal: the file's content hash is %s,\nthe seal's content_sha256 is %s. The file was changed after the operator vouched for it.", got, want)
		}
		if got != want {
			return fail(CheckContentHash, p, "does not match its receipt: the file's content hash is %s,\nthe receipt's content_sha256 is %s. The file was changed after it was minted.", got, want)
		}
	}
	for _, p := range sortedKeys(c.sealed) {
		got, want := c.sealed[p].contentHash(), c.seals[p+sealSuffix].ContentSHA256
		if got != want {
			what := "content hash (its lines other than recipients)"
			if c.sealed[p].meta != nil {
				what = "SHA-256 (of the whole file, recipients included)"
			}
			return fail(CheckContentHash, p, "does not match its seal: the file's %s is %s,\nthe seal's content_sha256 is %s. The file was changed after it was sealed. If the operator\nmade this change (an edit, or a re-key of a file that is not dotenv), check it and run\nmintmark seal on the file again.", what, got, want)
		}
	}
	return nil
}

// recipients: the file's recipients are exactly what .sops.yaml assigns to its path, and
// post-quantum unless classic ones are allowed (F14 check 4, F66, F29).
func (c *checker) checkRecipients() *Failure {
	sets := map[string][]string{}
	for p, f := range c.files {
		sets[p] = f.RecipientSet
	}
	for p, s := range c.sealed {
		sets[p] = s.recipientSet()
	}
	for _, p := range sortedKeys(sets) {
		got := sets[p]
		want, err := c.rules.RecipientsFor(p)
		if err != nil {
			return fail(CheckRecipients, p, "%v", err)
		}
		if !slices.Equal(got, want) {
			var lines []string
			for _, r := range want {
				if !slices.Contains(got, r) {
					lines = append(lines, "  missing: "+recipient.Short(r))
				}
			}
			for _, r := range got {
				if !slices.Contains(want, r) {
					lines = append(lines, "  extra:   "+recipient.Short(r))
				}
			}
			out := fail(CheckRecipients, p, "is encrypted to different recipients from those .sops.yaml assigns to its path:\n%s", strings.Join(lines, "\n"))
			if out.Hint = c.baseRulesHint(p, got); out.Hint == "" {
				out.Hint = c.previousRulesHint(p, got)
			}
			return out
		}
		if f := c.checkHostRecipients(p, got); f != nil {
			return f
		}
		if !c.allowClassic {
			for _, r := range got {
				if k, _ := recipient.Parse(r); k == recipient.Classic {
					return fail(CheckRecipients, p, "is encrypted to the classic X25519 recipient %s. Recipients must be\npost-quantum (age1pq1...) unless --allow-classic-recipients is given.", recipient.Short(r))
				}
			}
		}
	}
	return nil
}

// checkHostRecipients: a secret file anywhere under a directory the signed policy's template
// gives one of its hosts (hosts/<host>/..., at any depth, with any name) is encrypted to exactly
// the recipients the policy check approved for that host, whichever
// .sops.yaml rule its path happens to match first. So a file a minter was steered into
// encrypting to another rule's keys, by the service or name a request chose, is refused here
// too, independently of the minter (phase 6 review H1). Only a policy check 8 verified is used.
func (c *checker) checkHostRecipients(p string, got []string) *Failure {
	pol := c.checkedPolicy
	if pol == nil {
		return nil
	}
	host, ok := pol.HostOfDir(p)
	if !ok || pol.Host(host) == nil {
		return nil
	}
	want, err := policy.HostRecipients(pol, c.rules, host)
	if err != nil {
		return fail(CheckRecipients, p, "is at a path of host %s, whose recipients cannot be found: %v", host, err)
	}
	if slices.Equal(sortedCopy(got), want) {
		return nil
	}
	var lines []string
	for _, r := range want {
		if !slices.Contains(got, r) {
			lines = append(lines, "  missing: "+recipient.Short(r))
		}
	}
	for _, r := range got {
		if !slices.Contains(want, r) {
			lines = append(lines, "  extra:   "+recipient.Short(r))
		}
	}
	return fail(CheckRecipients, p, "is under host %s's directory but is not encrypted to the recipients the policy gives\nthat host (those of its sample path %s):\n%s\n"+
		"A .sops.yaml rule matching this path before the host's own gives it other keys. Anchor each\n"+
		"rule's path_regex at ^ so a host's paths match only its rule, sign .sops.yaml again and\nre-key the file.",
		host, pol.SamplePath(host), strings.Join(lines, "\n"))
}

func sortedCopy(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return out
}

// names: a minted file holds exactly one variable, its receipt's name (F14 check 6).
func (c *checker) checkNames() *Failure {
	for _, p := range sortedKeys(c.files) {
		vars, name := c.files[p].Variables, c.receipts[p+receiptSuffix].Name
		if len(vars) != 1 || vars[0] != name {
			return fail(CheckNames, p, "holds %s, but its receipt is for %s alone.\nA minted file holds exactly one variable, the one named in its receipt.", strings.Join(vars, ", "), name)
		}
	}
	for _, p := range sortedKeys(c.sealed) {
		f := c.sealed[p].dotenv
		if f == nil {
			continue
		}
		vars := slices.Clone(f.Variables)
		slices.Sort(vars)
		if want := c.seals[p+sealSuffix].Names; !slices.Equal(vars, want) {
			return fail(CheckNames, p, "holds %s, but its seal lists %s. The file's variables changed after it was\nsealed: check the change, then run mintmark seal on the file again.", strings.Join(vars, ", "), strings.Join(want, ", "))
		}
	}
	return nil
}

// duplicates: no variable name in two dotenv secret files with the same recipient set, across
// the whole repository (F14 check 9).
func (c *checker) checkDuplicates() *Failure {
	groups := map[string]map[string]string{} // recipient set -> variable -> path
	for _, p := range c.tree.paths {
		e := c.tree.get(p)
		if e == nil || e.format != sopsfile.Dotenv || !isDotenvName(p) {
			continue
		}
		f := c.files[p]
		if s := c.sealed[p]; s != nil {
			f = s.dotenv
		}
		if f == nil {
			var err error
			if f, err = sopsfile.Parse(p, e.data); err != nil {
				if f, err = sopsfile.ParseSealed(p, e.data); err != nil {
					continue // outside the path arguments and not parseable: not this run's concern
				}
			}
		}
		key := strings.Join(f.RecipientSet, "\n")
		if groups[key] == nil {
			groups[key] = map[string]string{}
		}
		for _, v := range f.Variables {
			if prev, ok := groups[key][v]; ok {
				return fail(CheckDuplicates, p, "defines %s, which %s also defines, for the same recipients.\nA host's secrets must not define a variable twice: which value it gets would depend on load order.", v, prev)
			}
			groups[key][v] = p
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// previousRulesHint names F82's cause: with --base, a file this change adds that is encrypted to
// exactly what the previous .sops.yaml assigned to its path was minted by a minter that has not
// loaded the new .sops.yaml yet. It returns "" when that is not the cause, or cannot be told.
func (c *checker) previousRulesHint(p string, got []string) string {
	if c.baseCommit == nil || c.base.files[p] != nil {
		return ""
	}
	data, changedIn, ok, err := c.baseCommit.PreviousSopsYAML(sopsrules.MaxSize)
	if err != nil || !ok || len(data) > sopsrules.MaxSize {
		return ""
	}
	prev, err := sopsrules.Load(data)
	if err != nil {
		return ""
	}
	defer prev.Close()
	want, err := prev.RecipientsFor(p)
	if err != nil || !slices.Equal(want, got) {
		return ""
	}
	return fmt.Sprintf("these are the recipients the previous .sops.yaml assigned to this path, before commit %s\n"+
		"changed it. The minter has probably not loaded the new .sops.yaml yet: update the minter,\n"+
		"then mint this secret again.", changedIn[:min(12, len(changedIn))])
}
