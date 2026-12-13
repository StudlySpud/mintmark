package operator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/seal"
	"github.com/StudlySpud/mintmark/internal/sign"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// SignOptions are mintmark sign's flags and files.
type SignOptions struct {
	Repo, Policy, Key, OperatorSigners string
	Confirm                            ConfirmOptions
	AllSeals                           bool // --all-seals: every seal in the repository (F70)
	Files                              []string
}

// signTarget is one file sign was given, with the namespace its signature is made in.
type signTarget struct {
	path, ns string
	seal     *seal.Seal // for a seal: the seal as it is, whose signature is replaced
}

// Sign runs mintmark sign (F75, FR-010, FR-018a): it recognises each file (the policy,
// .sops.yaml or a seal), runs policy check first when the policy or .sops.yaml is among them and
// signs nothing if it fails, names the signing key's operator, shows the plan, and writes each
// <file>.sig, or for a seal replaces its signature, keeping its body and setting sealed_by to the
// signer's name (F85). A seal is re-signed only if its current signature is valid, so re-signing
// never vouches for a seal nobody trusted.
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
	if o.AllSeals {
		working, err := gitread.WorkingFiles(repo)
		if err != nil {
			return report(io, CannotRun("cannot list the repository's files: %v", err))
		}
		for _, rel := range working {
			if strings.HasSuffix(rel, ".seal") {
				files = append(files, filepath.Join(repo, filepath.FromSlash(rel)))
			}
		}
		if len(files) == 0 {
			fmt.Fprintln(io.Stdout, "There are no seals in the repository. Nothing was signed.")
			return ExitOK
		}
	}
	var targets []signTarget
	checkPolicy, checkSops := policyPath, filepath.Join(repo, ".sops.yaml")
	needCheck, seals := false, false
	for _, f := range files {
		t, err := recognise(f, policyPath)
		if err != nil {
			return report(io, err)
		}
		switch t.ns {
		case NSPolicy:
			checkPolicy, needCheck = f, true
		case NSSops:
			checkSops, needCheck = f, true
		case seal.Namespace:
			seals = true
		}
		targets = append(targets, t)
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
		return report(io, CannotRun("re-signing a seal needs the operator signers (%v): they name the signer and vouch for\nthe seal being replaced. Nothing was signed.", err))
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
		ok, err := CheckPolicyFiles(io, checkPolicy, checkSops)
		if err != nil {
			return report(io, err)
		}
		if !ok {
			fmt.Fprintln(io.Stderr, "Nothing was signed: fix what policy check reports, then sign again.")
			return ExitFailed
		}
	}

	var refusals []string
	for _, t := range targets {
		if t.seal == nil {
			continue
		}
		if _, err := verifySeal(t.seal, trusted); err != nil {
			refusals = append(refusals, fmt.Sprintf("%s: its signature is not valid (%v). Re-signing would vouch for a seal no\n  trusted key made: check the file, then seal it again with mintmark seal", displayPath(repo, t.path), err))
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
		plan.Add("sign", t.path+".sig", t.ns)
	}
	if proceed, code := Confirm(io, &plan, o.Confirm); !proceed {
		return code
	}
	one := []sshsig.Signer{{Principals: []string{"signer"}, PublicKey: pk}}
	for _, t := range targets {
		data, err := os.ReadFile(t.path)
		if err != nil {
			return report(io, CannotRun("cannot read %s: %v", t.path, err))
		}
		message, out, outFile := data, func(sig []byte) []byte { return sig }, t.path+".sig"
		if t.seal != nil {
			message = seal.ForSigner(t.seal, name)
			out = func(sig []byte) []byte { return seal.Assemble(message, sig) }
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
		if err := signers.WriteAtomic(outFile, out(sig), 0o644); err != nil {
			return report(io, Failed("writing %s: %v", outFile, err))
		}
		fmt.Fprintf(io.Stdout, "wrote %s\n", displayPath(repo, outFile))
	}
	return ExitOK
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

func statErr(p string) error {
	_, err := os.Stat(p)
	return err
}

// recognise says how a file given to sign is signed (FR-010): the policy in use or any file
// named policy.yaml, or .sops.yaml. Anything else is refused before anything is signed.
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
		s, err := seal.Parse(data)
		if err != nil {
			return signTarget{}, CannotRun("%s is not a valid seal: %v. Nothing was signed.", f, err)
		}
		return signTarget{path: f, ns: seal.Namespace, seal: s}, nil
	}
	return signTarget{}, CannotRun("%s is not a policy, .sops.yaml or seal, so mintmark sign does not know how to sign it. Nothing was signed.", f)
}

func sameFile(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}
