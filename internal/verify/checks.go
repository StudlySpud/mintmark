package verify

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/recipient"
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
Add these lines to .gitattributes so Git never converts secret files and receipts (F60):
  *.env.sops -text
  .env.sops -text
  *.mint -text
  *.seal -text
  *.accept -text
then check the files out again.`

// checker runs the checks over one tree.
type checker struct {
	tree         *tree
	scope        []string // empty: everything
	rules        *sopsrules.Rules
	signers      []sshsig.Signer
	allowClassic bool
	base         *tree           // the base commit's files, with --base; nil otherwise
	baseCommit   *gitread.Commit // the base commit, with --base
	baseRef      string          // --base as given

	receipts    map[string]*receipt.Receipt // by receipt path
	files       map[string]*sopsfile.File   // dotenv secret files, by path
	counts      Counts
	changes     []Change // with --base, once rotation has compared
	rotationRan bool     // the rotation check ran: --base was given and every earlier check passed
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
	if strings.HasSuffix(p, receiptSuffix) {
		return under(p) || under(strings.TrimSuffix(p, receiptSuffix))
	}
	return under(p) || under(p+receiptSuffix)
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
	return base == ".env" || p == ".sops.yaml" || strings.HasPrefix(p, ".mintmark/")
}

func (c *checker) run() *Failure {
	for _, p := range c.tree.paths {
		e := c.tree.get(p)
		switch {
		case e == nil || !c.inScope(p):
		case strings.HasSuffix(p, receiptSuffix):
			c.counts.Receipts++
		case e.format != sopsfile.NotSOPS:
			c.counts.SecretFiles++
		}
	}
	for _, check := range []func() *Failure{
		c.checkEnvPlaintext,
		c.checkTrustFiles,
		c.checkLineEndings,
		c.checkPairing,
		c.checkReceipts,
		c.checkSignatures,
		c.checkParse,
		c.checkContentHash,
		c.checkRecipients,
		c.checkNames,
		c.checkDuplicates,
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
		if e == nil || !c.inScope(p) || (e.format == sopsfile.NotSOPS && !strings.HasSuffix(p, receiptSuffix)) {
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
		case strings.HasSuffix(base, sealSuffix), strings.HasSuffix(base, acceptSuffix):
			return fail(CheckPairing, p, "seals and approvals are not accepted yet (milestone 3)")
		case strings.HasSuffix(base, receiptSuffix):
			secret := strings.TrimSuffix(p, receiptSuffix)
			if s := c.tree.get(secret); s == nil || s.format == sopsfile.NotSOPS {
				return fail(CheckPairing, p, "is a receipt with no SOPS-encrypted file beside it (%s)", secret)
			}
		case e.format != sopsfile.NotSOPS:
			if !isDotenvSecret(e) {
				return fail(CheckPairing, p, "is a SOPS-encrypted file without a receipt. Only dotenv files named *.env.sops are\nminted; other SOPS files (YAML, JSON, INI, binary, or any other name) cannot be verified,\nand hand-written files need a seal, which arrives in milestone 3.")
			}
			if c.tree.get(p+receiptSuffix) == nil {
				return fail(CheckPairing, p, "is a SOPS-encrypted file without a receipt (%s%s). Every secret file must\ncome from the minter; a file encrypted any other way cannot be verified.", base, receiptSuffix)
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

// signature: signed for mintmark/v1 by an allowed key whose entry lists minted_by, valid at
// minted_at (F14 check 2, F84).
func (c *checker) checkSignatures() *Failure {
	for _, p := range sortedKeys(c.receipts) {
		rc := c.receipts[p]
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
	return nil
}

// content-hash: the file's content hash equals its receipt's (F14 check 3).
func (c *checker) checkContentHash() *Failure {
	for _, p := range sortedKeys(c.files) {
		got, want := c.files[p].ContentHash, c.receipts[p+receiptSuffix].ContentSHA256
		if got != want {
			return fail(CheckContentHash, p, "does not match its receipt: the file's content hash is %s,\nthe receipt's content_sha256 is %s. The file was changed after it was minted.", got, want)
		}
	}
	return nil
}

// recipients: the file's recipients are exactly what .sops.yaml assigns to its path, and
// post-quantum unless classic ones are allowed (F14 check 4, F66, F29).
func (c *checker) checkRecipients() *Failure {
	for _, p := range sortedKeys(c.files) {
		f := c.files[p]
		want, err := c.rules.RecipientsFor(p)
		if err != nil {
			return fail(CheckRecipients, p, "%v", err)
		}
		if !slices.Equal(f.RecipientSet, want) {
			var lines []string
			for _, r := range want {
				if !slices.Contains(f.RecipientSet, r) {
					lines = append(lines, "  missing: "+short(r))
				}
			}
			for _, r := range f.RecipientSet {
				if !slices.Contains(want, r) {
					lines = append(lines, "  extra:   "+short(r))
				}
			}
			out := fail(CheckRecipients, p, "is encrypted to different recipients from those .sops.yaml assigns to its path:\n%s", strings.Join(lines, "\n"))
			out.Hint = c.previousRulesHint(p, f.RecipientSet)
			return out
		}
		if !c.allowClassic {
			for _, r := range f.Recipients {
				if r.Kind == recipient.Classic {
					return fail(CheckRecipients, p, "is encrypted to the classic X25519 recipient %s. Recipients must be\npost-quantum (age1pq1...) unless --allow-classic-recipients is given (F66).", short(r.Recipient))
				}
			}
		}
	}
	return nil
}

// names: a minted file holds exactly one variable, its receipt's name (F14 check 6).
func (c *checker) checkNames() *Failure {
	for _, p := range sortedKeys(c.files) {
		vars, name := c.files[p].Variables, c.receipts[p+receiptSuffix].Name
		if len(vars) != 1 || vars[0] != name {
			return fail(CheckNames, p, "holds %s, but its receipt is for %s alone.\nA minted file holds exactly one variable, the one named in its receipt.", strings.Join(vars, ", "), name)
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
		if e == nil || !isDotenvSecret(e) {
			continue
		}
		f := c.files[p]
		if f == nil {
			var err error
			if f, err = sopsfile.Parse(p, e.data); err != nil {
				continue // outside the path arguments and not parseable: not this run's concern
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

// short abbreviates a long recipient for messages.
func short(r string) string {
	if len(r) <= 24 {
		return r
	}
	return r[:16] + "..." + r[len(r)-6:]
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
		"changed it. The minter has probably not loaded the new .sops.yaml yet (F82): update the minter,\n"+
		"then mint this secret again.", changedIn[:min(12, len(changedIn))])
}
