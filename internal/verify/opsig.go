package verify

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// The namespaces the operator signs .sops.yaml and the policy in (contracts/operator-signers.md).
const (
	NSPolicy = "mintmark-policy/v1"
	NSSops   = "mintmark-sops/v1"
)

// maxSigSize bounds a .sig file; an armored operator signature is at most about 5.3 KiB.
const maxSigSize = 64 << 10

// policyFile is the policy check 8 checks: its name as shown, its bytes and its signature's.
type policyFile struct {
	name     string // DefaultPolicy, or --policy as given
	rel      string // its path in the repository, slash-separated; "" when it is outside
	data     []byte
	sig      []byte // nil when there is no .sig
	sigError error  // reading the .sig failed other than by its absence
}

// loadPolicy reads the policy named with --policy (exit 2 when it is missing), or the default
// when present; nil when there is none. It is read from the working tree: with --base, check 8
// verifies it against the base's operator keys, so a change cannot vouch for it (F59).
func loadPolicy(root string, staged *tree, flag string) (*policyFile, error) {
	name, file := DefaultPolicy, filepath.Join(root, filepath.FromSlash(DefaultPolicy))
	rel := DefaultPolicy
	if flag != "" {
		name, file, rel = flag, flag, ""
		absRoot, err1 := filepath.Abs(root)
		absFile, err2 := filepath.Abs(flag)
		if r, err := filepath.Rel(absRoot, absFile); err1 == nil && err2 == nil && err == nil && filepath.IsLocal(r) {
			rel = filepath.ToSlash(r)
		}
	}
	// With --staged, a policy inside the repository is read from the index, as every other file.
	read := func(suffix string, limit int64) ([]byte, error) {
		if staged != nil && rel != "" {
			return readWorkFile(root, staged, rel+suffix, limit)
		}
		return readLimited(file+suffix, limit, name+suffix)
	}
	data, err := read("", policy.MaxSize)
	if errors.Is(err, fs.ErrNotExist) {
		if flag != "" {
			return nil, fmt.Errorf("--policy %s: no such file", flag)
		}
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the policy %s: %v", name, err)
	}
	p := &policyFile{name: name, rel: rel, data: data}
	p.sig, p.sigError = read(".sig", maxSigSize)
	if errors.Is(p.sigError, fs.ErrNotExist) {
		p.sig, p.sigError = nil, nil
	}
	return p, nil
}

// verifyArmored checks an armored signature over data in namespace against the operator keys,
// at the current time (data-model.md Operator key.ValidAfter, Operator key.ValidBefore).
func verifyArmored(data, armored []byte, ns string, signers []sshsig.Signer) (*sshsig.Signer, error) {
	blob, err := sshsig.Unarmor(armored)
	if err != nil {
		return nil, err
	}
	sig, err := sshsig.ParseSignature(blob)
	if err != nil {
		return nil, err
	}
	return sshsig.VerifyWith(data, sig, sshsig.Options{Namespace: ns, KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: time.Now(), AtNow: true}, signers)
}

// signedWorking returns the working tree's file at rel when its rel+".sig" verifies against the
// operator keys given (the base's, with --base).
func signedWorking(root string, staged *tree, rel, ns string, limit int64, signers []sshsig.Signer) ([]byte, bool) {
	data, err := readWorkFile(root, staged, rel, limit)
	if err != nil {
		return nil, false
	}
	sig, err := readWorkFile(root, staged, rel+".sig", maxSigSize)
	if err != nil {
		return nil, false
	}
	if _, err := verifyArmored(data, sig, ns, signers); err != nil {
		return nil, false
	}
	return data, true
}

// operator-signatures (check 8): .sops.yaml and the policy, when there is one, are signed by an
// operator key in use, and the policy passes policy check against the .sops.yaml in use. Policy
// warnings are kept for the output and never fail (F14, F42, F43, F68). Skipped without operator
// signers (FR-013).
func (c *checker) checkOperatorSignatures() *Failure {
	if c.opSigners == nil {
		return nil
	}
	keys := "the operator keys"
	if c.base != nil {
		keys = "the operator keys at " + c.baseRef
	}

	sops := c.tree.files[".sops.yaml"]
	if sops == nil || sops.symlink {
		return fail(CheckOperatorSignatures, ".sops.yaml", "is missing or not a regular file, so its signature cannot be checked.")
	}
	sopsSig := c.tree.files[".sops.yaml.sig"]
	if sopsSig == nil {
		return fail(CheckOperatorSignatures, ".sops.yaml", "has no signature: .sops.yaml.sig is missing.\n"+
			"Review .sops.yaml, then sign it with mintmark sign .sops.yaml.")
	}
	if f := c.checkSigned(".sops.yaml", sops.data, sopsSig.data, sopsSig.symlink, NSSops, keys); f != nil {
		return f
	}

	p := c.policy
	if p == nil {
		return nil
	}
	if p.sigError != nil {
		return fail(CheckOperatorSignatures, p.name, "its signature could not be read: %v", p.sigError)
	}
	if p.sig == nil {
		return fail(CheckOperatorSignatures, p.name, "has no signature: %s.sig is missing.\n"+
			"Run mintmark policy check, then sign it with mintmark sign %s.", p.name, p.name)
	}
	if f := c.checkSigned(p.name, p.data, p.sig, false, NSPolicy, keys); f != nil {
		return f
	}
	pol, err := policy.Parse(p.data)
	if err != nil {
		return fail(CheckOperatorSignatures, p.name, "does not parse: %v.\nFix the policy; nothing is guessed or repaired. Then sign it again.", err)
	}
	findings := policy.Check(pol, c.rules)
	var errs []string
	for _, f := range findings {
		if f.Severity == policy.SeverityError {
			errs = append(errs, f.String())
		} else {
			c.warnings = append(c.warnings, f.String())
		}
	}
	if len(errs) > 0 {
		return fail(CheckOperatorSignatures, p.name, "fails policy check against .sops.yaml:\n%s\n"+
			"Fix the policy or .sops.yaml, check with mintmark policy check, then sign what changed.", strings.Join(errs, "\n"))
	}
	if f := c.checkF86(p, pol, sops.data); f != nil {
		return f
	}
	c.checkedPolicy = pol
	return nil
}

// checkF86 applies F86 to a policy whose signature verified: .sops.yaml is the one it names by
// hash, it names the repository being checked (when --repository is given), and, with --base,
// a changed policy has a greater serial than the base's. A base without a policy is first setup;
// a base policy that cannot be read is a failure, never first setup.
func (c *checker) checkF86(p *policyFile, pol *policy.Policy, sops []byte) *Failure {
	if err := policy.CheckSopsConfig(pol, sops); err != nil {
		return fail(CheckOperatorSignatures, ".sops.yaml", "%v.\nAn older signed .sops.yaml may have been restored; if this one is meant, sign it with the policy.", err)
	}
	if c.repository != "" {
		if err := policy.CheckRepository(pol, c.repository); err != nil {
			return fail(CheckOperatorSignatures, p.name, "%v.", err)
		}
	}
	if c.base == nil {
		return nil
	}
	if p.rel == "" {
		return fail(CheckOperatorSignatures, p.name, "is outside the repository, so with --base its serial cannot be compared with the base's:\ngive --policy a file inside the repository.")
	}
	e := c.base.files[p.rel]
	if e == nil || bytes.Equal(e.data, p.data) {
		return nil // first setup, or unchanged
	}
	if e.symlink {
		return fail(CheckOperatorSignatures, p.name, "at %s is a symbolic link, so its serial cannot be compared.", c.baseRef)
	}
	basePol, err := policy.Parse(e.data)
	if err != nil {
		return fail(CheckOperatorSignatures, p.name, "at %s does not parse (%v), so the new policy's serial cannot be compared with it.", c.baseRef, err)
	}
	if err := policy.CheckOrder(basePol, pol); err != nil {
		return fail(CheckOperatorSignatures, p.name, "%v. Sign the policy again with mintmark sign, which sets the next serial.", err)
	}
	return nil
}

// checkSigned verifies one file's signature and records who signed it.
func (c *checker) checkSigned(name string, data, sig []byte, sigSymlink bool, ns, keys string) *Failure {
	if sigSymlink {
		return fail(CheckOperatorSignatures, name, "its signature %s.sig is a symbolic link; it must be a regular file.", name)
	}
	who, err := verifyArmored(data, sig, ns, c.opSigners)
	if err != nil {
		return fail(CheckOperatorSignatures, name, "its signature %s.sig does not verify against %s: %v.\n"+
			"If it was edited after signing, review it and sign it again with mintmark sign %s;\n"+
			"a signature by a key that is not trusted yet needs that key added first, in a change of its own.", name, keys, err, name)
	}
	label := name
	if name == c.policyName() {
		label = "policy"
	}
	c.signedBy = append(c.signedBy, SignedBy{File: label, Name: who.Principals[0], Fingerprint: sshsig.Fingerprint(who.PublicKey)})
	return nil
}

func (c *checker) policyName() string {
	if c.policy == nil {
		return ""
	}
	return c.policy.name
}

// signedTrustFiles are the trust files a change may alter when signed by a base operator key
// (F59); the signer files are not among them.
var signedTrustFiles = map[string]struct{ file, ns string }{
	".sops.yaml":           {".sops.yaml", NSSops},
	".sops.yaml.sig":       {".sops.yaml", NSSops},
	DefaultPolicy:          {DefaultPolicy, NSPolicy},
	DefaultPolicy + ".sig": {DefaultPolicy, NSPolicy},
}

// signedChange reports whether a change to the trust file p is allowed: the file it signs is in
// the working tree with a signature by an operator key from the base.
func (c *checker) signedChange(p string) bool {
	s, ok := signedTrustFiles[p]
	if !ok || c.opSigners == nil {
		return false
	}
	data, sig := c.tree.files[s.file], c.tree.files[s.file+".sig"]
	if data == nil || sig == nil || data.symlink || sig.symlink {
		return false
	}
	_, err := verifyArmored(data.data, sig.data, s.ns, c.opSigners)
	return err == nil
}

// baseRulesHint explains a recipients failure after a signed .sops.yaml change: the file is still
// encrypted to what the base's .sops.yaml assigned to its path. "" when that is not the cause.
func (c *checker) baseRulesHint(p string, got []string) string {
	if c.baseRules == nil {
		return ""
	}
	want, err := c.baseRules.RecipientsFor(p)
	if err != nil || !slices.Equal(want, got) {
		return ""
	}
	if c.base.files[p] == nil {
		return "these are the recipients the base's .sops.yaml assigns to this path; this change edits\n" +
			".sops.yaml. The minter has probably not loaded the new .sops.yaml yet: update the\n" +
			"minter, then mint this secret again."
	}
	return "these are the recipients the base's .sops.yaml assigns to this path; this change edits\n" +
		".sops.yaml but has not re-keyed this file. Run mintmark rekey, which re-keys every file the\n" +
		"change affects and signs .sops.yaml."
}
