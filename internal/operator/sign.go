package operator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/StudlySpud/mintmark/internal/sign"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// SignOptions are mintmark sign's flags and files.
type SignOptions struct {
	Repo, Policy, Key, OperatorSigners string
	Confirm                            ConfirmOptions
	Files                              []string
}

// signTarget is one file sign was given, with the namespace its signature is made in.
type signTarget struct {
	path, ns string
}

// Sign runs mintmark sign for the policy and .sops.yaml (F75, FR-010, FR-018a): it recognises
// each file, runs policy check first when either is among them and signs nothing if it fails,
// names the signing key's operator, shows the plan, and writes each <file>.sig.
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

	var targets []signTarget
	checkPolicy, checkSops := policyPath, filepath.Join(repo, ".sops.yaml")
	for _, f := range o.Files {
		t, err := recognise(f, policyPath)
		if err != nil {
			return report(io, err)
		}
		switch t.ns {
		case NSPolicy:
			checkPolicy = f
		case NSSops:
			checkSops = f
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
	switch ss, err := loadOperatorSigners(signersPath); {
	case err != nil && o.OperatorSigners == "" && errors.Is(statErr(signersPath), os.ErrNotExist):
		fmt.Fprintf(io.Stdout, "signing with %s: no operator signers at %s yet, so its name cannot be shown\n", fp, signersPath)
	case err != nil:
		return report(io, err)
	default:
		name, err := signers.NameFor(ss, pk)
		if err != nil {
			return report(io, CannotRun("%v. Nothing was signed.", err))
		}
		fmt.Fprintf(io.Stdout, "signing as %s (%s)\n", name, fp)
	}

	fmt.Fprintln(io.Stdout)
	ok, err := CheckPolicyFiles(io, checkPolicy, checkSops)
	if err != nil {
		return report(io, err)
	}
	if !ok {
		fmt.Fprintln(io.Stderr, "Nothing was signed: fix what policy check reports, then sign again.")
		return ExitFailed
	}

	fmt.Fprintln(io.Stdout)
	var plan Plan
	for _, t := range targets {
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
		sig, err := sign.Sign(ctx, key, t.ns, data)
		if err != nil {
			return report(io, Failed("%v", err))
		}
		// The signature must be by the key named, which an ssh-agent holding other keys could
		// otherwise not guarantee.
		if _, err := verifyFile(data, sig, t.ns, one); err != nil {
			return report(io, Failed("the signature ssh-keygen made for %s is not by key %s (%v); %s.sig was not written", t.path, fp, err, t.path))
		}
		if err := signers.WriteAtomic(t.path+".sig", sig, 0o644); err != nil {
			return report(io, Failed("writing %s.sig: %v", t.path, err))
		}
		fmt.Fprintf(io.Stdout, "wrote %s.sig\n", t.path)
	}
	return ExitOK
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
		return signTarget{f, NSPolicy}, nil
	case base == ".sops.yaml":
		return signTarget{f, NSSops}, nil
	case strings.HasSuffix(base, ".seal"):
		return signTarget{}, CannotRun("%s: re-signing seals is not built yet. Nothing was signed.", f)
	}
	return signTarget{}, CannotRun("%s is not a policy, .sops.yaml or seal, so mintmark sign does not know how to sign it. Nothing was signed.", f)
}

func sameFile(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}
