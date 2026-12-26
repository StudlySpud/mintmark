package operator

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/seal"
	"github.com/StudlySpud/mintmark/internal/sign"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/sshsig"
	"golang.org/x/crypto/ssh"
)

// SealOptions are mintmark seal's flags and files.
type SealOptions struct {
	Repo, Key, OperatorSigners string
	All                        bool
	Confirm                    ConfirmOptions
	Files                      []string
}

// operator is who signs: the key named, its public half and its name in the operator signers.
type operator struct {
	ui      *IO // where progress is reported
	key     string
	pub     ssh.PublicKey
	name    string
	signers []sshsig.Signer
}

// loadOperator finds the signing key's operator name in the operator signers (F85, FR-018a). A
// key with no entry, or no operator signers at all, stops the command: its seal would not verify.
func loadOperator(io *IO, repo, keyFlag, signersFlag string) (*operator, error) {
	key, err := sign.Key(keyFlag)
	if err != nil {
		return nil, CannotRun("%v. Nothing was signed.", err)
	}
	pub, err := sign.PublicKey(context.Background(), key)
	if err != nil {
		return nil, CannotRun("%v. Nothing was signed.", err)
	}
	path := signersFlag
	if path == "" {
		path = filepath.Join(repo, filepath.FromSlash(OperatorSignersFile))
	}
	ss, err := loadOperatorSigners(path)
	if err != nil {
		return nil, err
	}
	name, err := signers.NameFor(ss, pub)
	if err != nil {
		return nil, CannotRun("%v. Nothing was signed.", err)
	}
	fmt.Fprintf(io.Stdout, "signing as %s (%s)\n", name, sshsig.Fingerprint(pub))
	return &operator{ui: io, key: key, pub: pub, name: name, signers: ss}, nil
}

// signVerified signs message in namespace and checks the signature is by the operator's key,
// which an ssh-agent holding other keys could otherwise not guarantee.
func (o *operator) signVerified(namespace string, message []byte) ([]byte, error) {
	sig, err := sign.Sign(context.Background(), o.key, namespace, message)
	if err != nil {
		return nil, err
	}
	one := []sshsig.Signer{{Principals: []string{o.name}, PublicKey: o.pub}}
	if _, err := verifyArmored(message, sig, namespace, one, time.Now()); err != nil {
		return nil, fmt.Errorf("the signature ssh-keygen made is not by key %s (%v)", sshsig.Fingerprint(o.pub), err)
	}
	return sig, nil
}

func verifyArmored(message, armored []byte, ns string, ss []sshsig.Signer, at time.Time) (*sshsig.Signer, error) {
	blob, err := sshsig.Unarmor(armored)
	if err != nil {
		return nil, err
	}
	sig, err := sshsig.ParseSignature(blob)
	if err != nil {
		return nil, err
	}
	return sshsig.VerifyWith(message, sig, sshsig.Options{Namespace: ns, KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: at}, ss)
}

// candidate is one file seal was asked to seal, as read: never decrypted (F72).
type candidate struct {
	rel     string
	data    []byte
	dotenv  *sopsfile.File
	meta    *sopsfile.Meta
	refusal string
	// readable is what anyone can read in a file that is not dotenv; nil for a dotenv file, whose
	// strict parsing refuses any value that is not encrypted.
	readable *sopsfile.Readable
}

// maxShownKeys caps the keys one message lists.
const maxShownKeys = 20

func shownKeys(keys []string) string {
	if n := len(keys) - maxShownKeys; n > 0 {
		return strings.Join(keys[:maxShownKeys], ", ") + fmt.Sprintf(" and %d more", n)
	}
	return strings.Join(keys, ", ")
}

// readableNote names what the file leaves readable on purpose, or "": keys SOPS does not encrypt
// because of their name, and plaintext comments. Never a value.
func (c *candidate) readableNote() string {
	if c.readable == nil || len(c.readable.Named) == 0 {
		return ""
	}
	return "readable in Git: " + shownKeys(c.readable.Named)
}

// unencrypted is why the file must not be sealed when it holds a value that is readable though
// its key does not say so, or "".
func (c *candidate) unencrypted() string {
	if c.readable == nil || len(c.readable.Unexpected) == 0 {
		return ""
	}
	return "not encrypted: " + shownKeys(c.readable.Unexpected) + ". sops cannot decrypt a file with a readable value,\n" +
		"  unless its key ends in _unencrypted. If the value is a secret and was committed, replace it"
}

func (c *candidate) hash() string {
	if c.dotenv != nil {
		return c.dotenv.ContentHash
	}
	return c.meta.ContentHash
}

func (c *candidate) recipients() []string {
	if c.dotenv != nil {
		return c.dotenv.RecipientSet
	}
	return c.meta.RecipientSet
}

// names returns a dotenv file's variable names, sorted, for its seal; nil for other formats.
func (c *candidate) names() []string {
	if c.dotenv == nil {
		return nil
	}
	n := slices.Clone(c.dotenv.Variables)
	slices.Sort(n)
	return n
}

// Seal runs mintmark seal (F72, F76, FR-022, FR-023): it checks every file it is to seal as
// verify would (pairing, strict parsing, recipients, duplicate names), refuses all of them if
// any fails, leaves a file whose seal still matches alone, and writes and signs the rest after
// one confirmation. It decrypts nothing.
func Seal(io *IO, o SealOptions) int {
	repo, err := Repo(o.Repo)
	if err != nil {
		return report(io, err)
	}
	abs, err := filepath.Abs(repo)
	if err != nil {
		return report(io, CannotRun("cannot resolve %s", repo))
	}
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return report(io, CannotRun("cannot resolve %s", repo))
	}

	var rels []string
	working, err := gitread.WorkingFiles(repo)
	if err != nil {
		return report(io, CannotRun("cannot list the repository's files: %v", err))
	}
	if o.All {
		for _, rel := range working {
			if isSOPSFile(repo, rel) && !exists(repo, rel+".mint") && !exists(repo, rel+".seal") {
				rels = append(rels, rel)
			}
		}
	} else {
		for _, f := range o.Files {
			rel, err := repoRel(abs, f)
			if err != nil {
				return report(io, err)
			}
			if !isSOPSFile(repo, rel) {
				return report(io, CannotRun("%s is not a SOPS-encrypted file, so there is nothing to seal. Nothing was sealed.", rel))
			}
			rels = append(rels, rel)
		}
	}

	op, err := loadOperator(io, repo, o.Key, o.OperatorSigners)
	if err != nil {
		return report(io, err)
	}
	sopsData, err := os.ReadFile(filepath.Join(repo, ".sops.yaml"))
	if err != nil {
		return report(io, CannotRun("cannot read .sops.yaml: %v", err))
	}
	rules, err := sopsrules.Load(sopsData)
	if err != nil {
		return report(io, CannotRun("%v", err))
	}
	defer rules.Close()

	cands := make([]*candidate, 0, len(rels))
	for _, rel := range rels {
		cands = append(cands, examine(repo, rel, rules))
	}
	checkDuplicateNames(repo, working, cands)

	var plan Plan
	refused := false
	var todo []*candidate
	for _, c := range cands {
		switch {
		case c.refusal != "":
			refused = true
			fmt.Fprintf(io.Stderr, "refused: %s: %s\n", c.rel, c.refusal)
		case sealMatches(repo, c, op):
			fmt.Fprintf(io.Stdout, "%s: already sealed, and its seal matches; left as it is\n", c.rel)
		case c.unencrypted() != "":
			refused = true
			fmt.Fprintf(io.Stderr, "refused: %s: %s\n", c.rel, c.unencrypted())
		default:
			detail := "format " + sopsfile.FormatFor(c.rel)
			if n := c.names(); n != nil {
				detail = fmt.Sprintf("dotenv, %d names", len(n))
				if len(n) == 1 {
					detail = "dotenv, 1 name"
				}
			}
			if note := c.readableNote(); note != "" {
				detail += "; " + note
			}
			plan.Add("seal", c.rel, detail)
			todo = append(todo, c)
		}
	}
	if refused {
		fmt.Fprintln(io.Stderr, "No file listed above can be used as it is, so nothing was sealed. Fix them and run mintmark seal again.")
		return ExitFailed
	}
	if proceed, code := Confirm(io, &plan, o.Confirm); !proceed {
		return code
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, c := range todo {
		m := seal.Emit(seal.Fields{ContentSHA256: c.hash(), Names: c.names(), SealedBy: op.name, SealedAt: now})
		sig, err := op.signVerified(seal.Namespace, m)
		if err != nil {
			return report(io, Failed("%s: %v; its seal was not written", c.rel, err))
		}
		if err := writeCommitted(filepath.Join(repo, filepath.FromSlash(c.rel))+".seal", seal.Assemble(m, sig)); err != nil {
			return report(io, Failed("writing %s.seal: %v", c.rel, err))
		}
		fmt.Fprintf(io.Stdout, "wrote %s.seal\n", c.rel)
	}
	if len(todo) > 0 {
		sealed := make([]string, 0, len(todo))
		for _, c := range todo {
			sealed = append(sealed, c.rel)
		}
		if err := refreshIndexes(io, repo, sealed, nil); err != nil {
			return report(io, Failed("the seals were written, but the secrets index was not updated: %v. Run mintmark index to rewrite it.", err))
		}
	}
	return ClosingVerify(io, repo, len(todo) > 0)
}

// examine reads a file to be sealed and checks it as verify would check a sealed file: no
// receipt beside it, strict parsing, and recipients equal to .sops.yaml's for its path (FR-022).
func examine(repo, rel string, rules *sopsrules.Rules) *candidate {
	c := &candidate{rel: rel}
	if exists(repo, rel+".mint") {
		c.refusal = "it has a receipt (" + filepath.Base(rel) + ".mint): a minted file is never sealed, since a file has exactly one of the two"
		return c
	}
	if sd, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)) + ".seal"); err == nil && seal.IsMinted(sd) {
		c.refusal = "it has a minted-file seal: the operator vouched for it as a minted secret, which keeps its rotation;\n  sealing it as a hand-written file would drop that"
		return c
	}
	data, err := readBounded(filepath.Join(repo, filepath.FromSlash(rel)))
	if err != nil {
		c.refusal = err.Error()
		return c
	}
	c.data = data
	if sopsfile.FormatFor(rel) == sopsfile.FormatDotenv {
		if sopsfile.Detect(data) != sopsfile.Dotenv {
			c.refusal = "it is named as a dotenv file but is not a SOPS dotenv file"
			return c
		}
		c.dotenv, err = sopsfile.ParseSealed(rel, data)
	} else {
		if c.meta, err = sopsfile.Metadata(rel, data); err == nil {
			c.readable, err = sopsfile.FindReadable(rel, data)
		}
	}
	if err != nil {
		var se *sopsfile.Error
		if errors.As(err, &se) && se.Line > 0 {
			c.refusal = fmt.Sprintf("line %d: %s", se.Line, se.Msg)
		} else if errors.As(err, &se) {
			c.refusal = se.Msg
		} else {
			c.refusal = err.Error()
		}
		return c
	}
	want, err := rules.RecipientsFor(rel)
	if err != nil {
		c.refusal = err.Error()
		return c
	}
	if !slices.Equal(c.recipients(), want) {
		c.refusal = "its recipients differ from those .sops.yaml assigns to its path: re-key it with mintmark rekey, or fix .sops.yaml"
	}
	return c
}

// checkDuplicateNames refuses a dotenv candidate that defines a name another dotenv file with the
// same recipients defines (F14 check 9), among the repository's files and the candidates.
func checkDuplicateNames(repo string, working []string, cands []*candidate) {
	owner := map[string]string{} // recipient set + name -> path
	byRel := map[string]*candidate{}
	for _, c := range cands {
		byRel[c.rel] = c
	}
	for _, rel := range working {
		if sopsfile.FormatFor(rel) != sopsfile.FormatDotenv {
			continue
		}
		var f *sopsfile.File
		if c := byRel[rel]; c != nil {
			if c.refusal != "" || c.dotenv == nil {
				continue
			}
			f = c.dotenv
		} else {
			data, err := readBounded(filepath.Join(repo, filepath.FromSlash(rel)))
			if err != nil || sopsfile.Detect(data) != sopsfile.Dotenv {
				continue
			}
			if f, err = sopsfile.Parse(rel, data); err != nil {
				if f, err = sopsfile.ParseSealed(rel, data); err != nil {
					continue
				}
			}
		}
		set := strings.Join(f.RecipientSet, "\n")
		for _, v := range f.Variables {
			k := set + "\x00" + v
			prev, seen := owner[k]
			if !seen {
				owner[k] = rel
				continue
			}
			for _, p := range []string{rel, prev} {
				if c := byRel[p]; c != nil && c.refusal == "" {
					other := prev
					if p == prev {
						other = rel
					}
					c.refusal = fmt.Sprintf("it defines %s, which %s also defines for the same recipients: a host's secrets must not define a name twice", v, other)
				}
			}
		}
	}
}

// sealMatches reports whether the file already has a seal that verify would accept for it as it
// is now: same content hash and names, signed by a trusted operator key under its own name.
func sealMatches(repo string, c *candidate, op *operator) bool {
	data, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(c.rel)) + ".seal")
	if err != nil {
		return false
	}
	s, err := seal.Parse(data)
	if err != nil || s.CheckFormat(c.dotenv != nil) != nil || s.ContentSHA256 != c.hash() || !slices.Equal(s.Names, c.names()) {
		return false
	}
	sig, err := sshsig.ParseSignature(s.Signature) // Parse has unarmored it
	if err != nil {
		return false
	}
	_, err = sshsig.VerifyWith(s.Manifest, sig, sshsig.Options{Namespace: seal.Namespace, Principal: s.SealedBy,
		KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: s.SealedAt}, op.signers)
	return err == nil
}

// repoRel returns f's path relative to the repository's top (abs, symlinks resolved), with
// forward slashes; a file outside it, or missing, is refused.
func repoRel(abs, f string) (string, error) {
	fa, err := filepath.Abs(f)
	if err == nil {
		fa, err = filepath.EvalSymlinks(fa)
	}
	if err != nil {
		return "", CannotRun("%s does not exist. Nothing was changed.", f)
	}
	rel, err := filepath.Rel(abs, fa)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", CannotRun("%s is outside the repository. Nothing was changed.", f)
	}
	return filepath.ToSlash(rel), nil
}

// isSOPSFile reports whether the regular file at rel was written by SOPS.
func isSOPSFile(repo, rel string) bool {
	data, err := readBounded(filepath.Join(repo, filepath.FromSlash(rel)))
	return err == nil && sopsfile.Detect(data) != sopsfile.NotSOPS
}

func exists(repo, rel string) bool {
	_, err := os.Lstat(filepath.Join(repo, filepath.FromSlash(rel)))
	return err == nil
}

// readBounded reads a regular file of at most sopsfile.MaxFileSize bytes; symlinks are refused.
func readBounded(p string) ([]byte, error) {
	fi, err := os.Lstat(p)
	switch {
	case err != nil:
		return nil, err
	case !fi.Mode().IsRegular():
		return nil, &fs.PathError{Op: "read", Path: p, Err: errors.New("not a regular file")}
	case fi.Size() > sopsfile.MaxFileSize:
		return nil, errors.New("it is larger than 1 MiB")
	}
	return os.ReadFile(p)
}
