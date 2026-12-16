package operator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/StudlySpud/mintmark/internal/deletion"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/approval"
	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/seal"
	"github.com/StudlySpud/mintmark/internal/sign"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sshsig"
	"golang.org/x/crypto/ssh"
)

// SignOptions are mintmark sign's flags and files.
type SignOptions struct {
	Repo, Policy, Key, OperatorSigners string
	Confirm                            ConfirmOptions
	AllSeals                           bool // --all-seals: every seal in the repository (F70)
	AllApprovals                       bool // --all-approvals: every approval in the repository (F70, F83)
	Files                              []string
}

// signTarget is one file sign was given, with the namespace its signature is made in.
type signTarget struct {
	path, ns string
	data     []byte             // for the policy and .sops.yaml: the exact bytes to sign
	seal     *seal.Seal         // for a seal: the seal as it is, whose signature is replaced
	minted   *seal.Minted       // for a minted-file seal: likewise
	approval *approval.Approval // for an approval: likewise
	deletion *deletion.Approval // for a deletion approval: likewise
}

// Sign runs mintmark sign (F75, FR-010, FR-018a): it recognises each file (the policy,
// .sops.yaml, a seal or an approval), runs policy check first when the policy or .sops.yaml is
// among them and signs nothing if it fails, names the signing key's operator, shows the plan, and
// writes each <file>.sig, or for a seal or approval replaces its signature, keeping its body and
// setting sealed_by or accepted_by to the signer's name (F83, F85). A seal or approval is
// re-signed only if its current signature is valid, so re-signing never vouches for one nobody
// trusted; and nothing is signed unless the signer's own entry would accept the new signature.
func Sign(io *IO, o SignOptions) int {
	repo, err := Repo(o.Repo)
	if err != nil {
		return report(io, err)
	}
	policyPath := PolicyPath(io, repo, o.Policy)
	key, err := sign.Key(o.Key)
	if err != nil {
		return report(io, CannotRun("%v. Nothing was signed.", err))
	}

	files := o.Files
	if o.AllSeals || o.AllApprovals {
		working, err := gitread.WorkingFiles(repo)
		if err != nil {
			return report(io, CannotRun("cannot list the repository's files: %v", err))
		}
		for _, rel := range working {
			// git still lists a tracked file deleted from the working tree; verify skips it, so
			// sign does too.
			if _, err := os.Lstat(filepath.Join(repo, filepath.FromSlash(rel))); errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if (o.AllSeals && strings.HasSuffix(rel, ".seal")) || (o.AllApprovals && (strings.HasSuffix(rel, ".accept") || strings.HasSuffix(rel, deletion.Suffix))) {
				files = append(files, filepath.Join(repo, filepath.FromSlash(rel)))
			}
		}
		if len(files) == 0 {
			fmt.Fprintln(io.Stdout, "There are no seals or approvals to re-sign in the repository. Nothing was signed.")
			return ExitOK
		}
	}
	var targets []signTarget
	checkPolicy, checkSops := policyPath, filepath.Join(repo, ".sops.yaml")
	pi, si, seals := -1, -1, false
	seen := map[string]bool{}
	for _, f := range files {
		t, err := recognise(f, policyPath)
		if err != nil {
			return report(io, err)
		}
		if abs, err := filepath.Abs(t.path); err == nil {
			if seen[abs] {
				continue // given twice: signed once
			}
			seen[abs] = true
		}
		switch t.ns {
		case NSPolicy:
			checkPolicy, pi = f, len(targets)
		case NSSops:
			checkSops, si = f, len(targets)
		case seal.Namespace, seal.MintedNamespace, approval.Namespace, deletion.Namespace:
			seals = true
		}
		targets = append(targets, t)
	}
	// F86: the policy names the hash of the .sops.yaml signed with it, so the two are signed
	// together, and the policy's serial goes up each time it is signed.
	needCheck := pi >= 0
	var stamp policy.Stamp
	if si >= 0 && pi < 0 {
		return report(io, CannotRun("sign .sops.yaml together with the policy: mintmark sign %s %s. The policy records\n"+
			".sops.yaml's hash, so signing .sops.yaml alone would leave the two unbound (F86). Nothing was signed.", displayPath(repo, policyPath), displayPath(repo, checkSops)))
	}
	if needCheck {
		if si < 0 {
			t, err := recognise(checkSops, policyPath)
			if err != nil {
				return report(io, err)
			}
			si, targets = len(targets), append(targets, t)
		}
		sopsData, err := os.ReadFile(checkSops)
		if err != nil {
			return report(io, CannotRun("cannot read .sops.yaml: %v. Nothing was signed.", err))
		}
		if _, err := policyFileMode(checkPolicy); err != nil {
			return report(io, CannotRun("%v. Nothing was signed.", err))
		}
		policyData, err := os.ReadFile(checkPolicy)
		if err != nil {
			return report(io, CannotRun("cannot read the policy: %v. Nothing was signed.", err))
		}
		stamped, st, err := policy.SetSigned(policyData, policy.SHA256(sopsData))
		if err != nil {
			return report(io, CannotRun("%s: %v. Nothing was signed.", displayPath(repo, checkPolicy), err))
		}
		stamp, targets[pi].data, targets[si].data = st, stamped, sopsData
	}

	ctx := context.Background()
	pk, err := sign.PublicKey(ctx, key)
	if err != nil {
		return report(io, CannotRun("%v. Nothing was signed.", err))
	}
	fp := sshsig.Fingerprint(pk)
	signersPath := o.OperatorSigners
	if signersPath == "" {
		signersPath = filepath.Join(repo, filepath.FromSlash(OperatorSignersFile))
	}
	var name string
	var trusted []sshsig.Signer
	switch ss, err := loadOperatorSigners(signersPath); {
	case err != nil && seals:
		return report(io, CannotRun("re-signing a seal or approval needs the operator signers (%v): they name the signer and\nvouch for what is being replaced. Nothing was signed.", err))
	case err != nil && o.OperatorSigners == "" && errors.Is(statErr(signersPath), os.ErrNotExist):
		fmt.Fprintf(io.Stdout, "signing with %s: no operator signers at %s yet, so its name cannot be shown\n", fp, signersPath)
	case err != nil:
		return report(io, err)
	default:
		if name, err = signers.NameFor(ss, pk); err != nil {
			return report(io, CannotRun("%v. Nothing was signed.", err))
		}
		trusted = ss
		fmt.Fprintf(io.Stdout, "signing as %s (%s)\n", name, fp)
	}

	if needCheck {
		fmt.Fprintln(io.Stdout)
		ok, err := CheckPolicyData(io, checkPolicy, targets[pi].data, checkSops, targets[si].data, "once signed")
		if err != nil {
			return report(io, err)
		}
		if !ok {
			fmt.Fprintln(io.Stderr, "Nothing was signed: fix what policy check reports, then sign again.")
			return ExitFailed
		}
	}

	var refusals []string
	now := time.Now().UTC()
	for _, t := range targets {
		// The new signature must itself verify as verify will check it: by this key's entry, under
		// name, in the namespace, at the time the file keeps (a seal's sealed_at, an approval's
		// accepted_at) or now. Otherwise signing would replace a valid signature with one that
		// fails.
		if trusted != nil {
			at := now
			switch {
			case t.seal != nil:
				at = t.seal.SealedAt
			case t.minted != nil:
				at = t.minted.SealedAt
			case t.approval != nil:
				at = t.approval.AcceptedAt
			case t.deletion != nil:
				at = t.deletion.AcceptedAt
			}
			if !entryAccepts(trusted, pk, name, t.ns, at) {
				refusals = append(refusals, fmt.Sprintf("%s: the operator signers entry for %s (%s) does not allow signing it as %s in\n  namespace %s at %s, so the new signature would not verify. Check the entry's\n  valid-after, valid-before and namespaces", displayPath(repo, t.path), name, fp, name, t.ns, at.Format(time.RFC3339)))
				continue
			}
		}
		switch {
		case t.seal != nil:
			if _, err := verifySeal(t.seal, trusted); err != nil {
				refusals = append(refusals, fmt.Sprintf("%s: its signature is not valid (%v). Re-signing would vouch for a seal no\n  trusted key made: check the file, then seal it again with mintmark seal", displayPath(repo, t.path), err))
			}
		case t.minted != nil:
			if _, err := verifyMintedSeal(t.minted, trusted); err != nil {
				refusals = append(refusals, fmt.Sprintf("%s: its signature is not valid (%v). Re-signing would vouch for a minted file\n  no trusted key vouched for: check the file, then run mintmark seal --minted on it again from its receipt", displayPath(repo, t.path), err))
			}
		case t.deletion != nil:
			if _, err := verifyDeletion(t.deletion, trusted); err != nil {
				refusals = append(refusals, fmt.Sprintf("%s: its signature is not valid (%v). Re-signing would vouch for a deletion\n  approval no trusted key made: check it, and remove it or approve the deletion again", displayPath(repo, t.path), err))
			}
		case t.approval != nil:
			if _, err := verifyApproval(t.approval, trusted); err != nil {
				refusals = append(refusals, fmt.Sprintf("%s: its signature is not valid (%v). Re-signing would vouch for an approval\n  no trusted key made: check the change it approves, and remove it or approve it again", displayPath(repo, t.path), err))
			}
		}
	}
	if len(refusals) > 0 {
		for _, r := range refusals {
			fmt.Fprintf(io.Stderr, "refused: %s\n", r)
		}
		fmt.Fprintln(io.Stderr, "Nothing was signed.")
		return ExitFailed
	}

	fmt.Fprintln(io.Stdout)
	var plan Plan
	for _, t := range targets {
		if t.seal != nil {
			detail := "signature replaced; content_sha256, names and sealed_at kept"
			if t.seal.SealedBy != name {
				detail += "; sealed_by " + t.seal.SealedBy + " -> " + name
			}
			plan.Add("re-sign", displayPath(repo, t.path), detail)
			continue
		}
		if t.minted != nil {
			detail := "signature replaced; every field but sealed_by kept, sealed_at included"
			if t.minted.SealedBy != name {
				detail += "; sealed_by " + t.minted.SealedBy + " -> " + name
			}
			plan.Add("re-sign", displayPath(repo, t.path), detail)
			continue
		}
		if t.approval != nil || t.deletion != nil {
			detail := "signature replaced; every field but accepted_by kept, accepted_at included"
			by := ""
			if t.approval != nil {
				by = t.approval.AcceptedBy
			} else {
				by = t.deletion.AcceptedBy
			}
			if by != name {
				detail += "; accepted_by " + by + " -> " + name
			}
			plan.Add("re-sign", displayPath(repo, t.path), detail)
			continue
		}
		if t.ns == NSPolicy {
			from := "none"
			if stamp.OldSerial > 0 {
				from = fmt.Sprint(stamp.OldSerial)
			}
			plan.Add("update", displayPath(repo, t.path), fmt.Sprintf("serial %s -> %d; sops_config_sha256 %s, the .sops.yaml signed with it", from, stamp.NewSerial, stamp.SopsConfigSHA256))
		}
		plan.Add("sign", t.path+".sig", t.ns)
	}
	if proceed, code := Confirm(io, &plan, o.Confirm); !proceed {
		return code
	}
	one := []sshsig.Signer{{Principals: []string{"signer"}, PublicKey: pk}}
	for _, t := range targets {
		data := t.data
		if data == nil {
			if data, err = os.ReadFile(t.path); err != nil {
				return report(io, CannotRun("cannot read %s: %v", t.path, err))
			}
		}
		message, out, outFile := data, func(sig []byte) []byte { return sig }, t.path+".sig"
		switch {
		case t.seal != nil:
			message = seal.ForSigner(t.seal, name)
			out = func(sig []byte) []byte { return seal.Assemble(message, sig) }
			outFile = t.path
		case t.minted != nil:
			message = seal.ForSignerMinted(t.minted, name)
			out = func(sig []byte) []byte { return seal.Assemble(message, sig) }
			outFile = t.path
		case t.approval != nil:
			message = approval.ForSigner(t.approval, name)
			out = func(sig []byte) []byte { return approval.Assemble(message, sig) }
			outFile = t.path
		case t.deletion != nil:
			message = deletion.ForSigner(t.deletion, name)
			out = func(sig []byte) []byte { return deletion.Assemble(message, sig) }
			outFile = t.path
		}
		sig, err := sign.Sign(ctx, key, t.ns, message)
		if err != nil {
			return report(io, Failed("%v", err))
		}
		// The signature must be by the key named, which an ssh-agent holding other keys could
		// otherwise not guarantee.
		if _, err := verifyFile(message, sig, t.ns, one); err != nil {
			return report(io, Failed("the signature ssh-keygen made for %s is not by key %s (%v); %s was not written", t.path, fp, err, outFile))
		}
		if t.ns == NSPolicy {
			if err := writePolicyFile(t.path, data); err != nil {
				return report(io, Failed("writing %s: %v", t.path, err))
			}
			fmt.Fprintf(io.Stdout, "wrote %s (serial %d)\n", displayPath(repo, t.path), stamp.NewSerial)
		}
		if err := signers.WriteAtomic(outFile, out(sig), 0o644); err != nil {
			return report(io, Failed("writing %s: %v", outFile, err))
		}
		fmt.Fprintf(io.Stdout, "wrote %s\n", displayPath(repo, outFile))
	}
	return ExitOK
}

// entryAccepts reports whether some entry in ss for key pk lists name, permits namespace ns and is
// valid at at: whether a signature by pk would pass verify's check of the file signed.
func entryAccepts(ss []sshsig.Signer, pk ssh.PublicKey, name, ns string, at time.Time) bool {
	want := pk.Marshal()
	for i := range ss {
		e := &ss[i]
		if bytes.Equal(e.PublicKey.Marshal(), want) && e.HasPrincipal(name) && e.PermitsNamespace(ns) && e.ValidAt(at) {
			return true
		}
	}
	return false
}

// verifySeal checks a seal's signature as verify does: by an operator key whose entry lists
// sealed_by, valid at sealed_at.
func verifySeal(s *seal.Seal, ss []sshsig.Signer) (*sshsig.Signer, error) {
	sig, err := sshsig.ParseSignature(s.Signature) // Parse has unarmored it
	if err != nil {
		return nil, err
	}
	return sshsig.VerifyWith(s.Manifest, sig, sshsig.Options{Namespace: seal.Namespace, Principal: s.SealedBy,
		KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: s.SealedAt}, ss)
}

// verifyMintedSeal checks a minted-file seal's signature as verify does.
func verifyMintedSeal(m *seal.Minted, ss []sshsig.Signer) (*sshsig.Signer, error) {
	sig, err := sshsig.ParseSignature(m.Signature)
	if err != nil {
		return nil, err
	}
	return sshsig.VerifyWith(m.Manifest, sig, sshsig.Options{Namespace: seal.MintedNamespace, Principal: m.SealedBy,
		KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: m.SealedAt}, ss)
}

// verifyApproval checks an approval's signature as verify does: by an operator key whose entry
// lists accepted_by, valid at accepted_at.
func verifyApproval(a *approval.Approval, ss []sshsig.Signer) (*sshsig.Signer, error) {
	sig, err := sshsig.ParseSignature(a.Signature)
	if err != nil {
		return nil, err
	}
	return sshsig.VerifyWith(a.Manifest, sig, sshsig.Options{Namespace: approval.Namespace, Principal: a.AcceptedBy,
		KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: a.AcceptedAt}, ss)
}

// verifyDeletion checks a deletion approval's signature as verify does.
func verifyDeletion(d *deletion.Approval, ss []sshsig.Signer) (*sshsig.Signer, error) {
	sig, err := sshsig.ParseSignature(d.Signature)
	if err != nil {
		return nil, err
	}
	return sshsig.VerifyWith(d.Manifest, sig, sshsig.Options{Namespace: deletion.Namespace, Principal: d.AcceptedBy,
		KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: d.AcceptedAt}, ss)
}

func statErr(p string) error {
	_, err := os.Stat(p)
	return err
}

// recognise says how a file given to sign is signed (FR-010): the policy in use or any file
// named policy.yaml, .sops.yaml, a *.seal or a *.accept. Anything else is refused before
// anything is signed.
func recognise(f, policyPath string) (signTarget, error) {
	fi, err := os.Stat(f)
	if err != nil || !fi.Mode().IsRegular() {
		return signTarget{}, CannotRun("%s is not a file. Nothing was signed.", f)
	}
	base := filepath.Base(f)
	switch {
	case base == "policy.yaml" || sameFile(f, policyPath):
		return signTarget{path: f, ns: NSPolicy}, nil
	case base == ".sops.yaml":
		return signTarget{path: f, ns: NSSops}, nil
	case strings.HasSuffix(base, ".seal"):
		data, err := readBounded(f)
		if err != nil {
			return signTarget{}, CannotRun("cannot read %s: %v. Nothing was signed.", f, err)
		}
		if seal.IsMinted(data) {
			m, err := seal.ParseMinted(data)
			if err != nil {
				return signTarget{}, CannotRun("%s is not a valid minted-file seal: %v. Nothing was signed.", f, err)
			}
			return signTarget{path: f, ns: seal.MintedNamespace, minted: m}, nil
		}
		s, err := seal.Parse(data)
		if err != nil {
			return signTarget{}, CannotRun("%s is not a valid seal: %v. Nothing was signed.", f, err)
		}
		return signTarget{path: f, ns: seal.Namespace, seal: s}, nil
	case strings.HasSuffix(base, ".accept"):
		data, err := readBounded(f)
		if err != nil {
			return signTarget{}, CannotRun("cannot read %s: %v. Nothing was signed.", f, err)
		}
		a, err := approval.Parse(data)
		if err != nil {
			return signTarget{}, CannotRun("%s is not a valid approval: %v. Nothing was signed.", f, err)
		}
		return signTarget{path: f, ns: approval.Namespace, approval: a}, nil
	case strings.HasSuffix(base, deletion.Suffix):
		data, err := readBounded(f)
		if err != nil {
			return signTarget{}, CannotRun("cannot read %s: %v. Nothing was signed.", f, err)
		}
		d, err := deletion.Parse(data)
		if err != nil {
			return signTarget{}, CannotRun("%s is not a valid deletion approval: %v. Nothing was signed.", f, err)
		}
		return signTarget{path: f, ns: deletion.Namespace, deletion: d}, nil
	}
	return signTarget{}, CannotRun("%s is not a policy, .sops.yaml, seal or approval, so mintmark sign does not know how to sign it. Nothing was signed.", f)
}

func sameFile(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}
