package verify

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/approval"
	"github.com/StudlySpud/mintmark/internal/deletion"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/seal"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// SignedByFormat names the JSON document --signed-by --json writes (contracts/verify-cli.md).
const SignedByFormat = "mintmark-signed-by/v1"

// Kinds of file --signed-by lists.
const (
	KindPolicy     = "policy"
	KindSopsConfig = "sops-config"
	KindSeal       = "seal"
	KindApproval   = "approval"
)

// SignedByOptions select what --signed-by lists.
type SignedByOptions struct {
	Repo            string
	Fingerprint     string // SHA256:… as ssh-keygen -l prints it
	Policy          string // --policy; default .mintmark/policy.yaml
	OperatorSigners string // --operator-signers; default .mintmark/operator_signers
}

// SignedFile is one file whose signature is by the key asked about.
type SignedFile struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	Verifies bool   `json:"verifies"`
}

// SignedByResult is --signed-by's answer.
type SignedByResult struct {
	Format      string       `json:"format"`
	Fingerprint string       `json:"fingerprint"`
	Files       []SignedFile `json:"files"`
}

// ListSignedBy lists the policy, .sops.yaml and every seal whose signature was made with the key of
// the given fingerprint, whether or not that key is trusted, and says whether each signature
// verifies against the operator signers (F70: what an operator key signed, before it is retired).
// It reads the working tree only, and decrypts nothing.
func ListSignedBy(o SignedByOptions) (*SignedByResult, error) {
	if !strings.HasPrefix(o.Fingerprint, "SHA256:") || len(o.Fingerprint) != len("SHA256:")+43 {
		return nil, fmt.Errorf("--signed-by needs a key fingerprint as ssh-keygen -l prints it, such as SHA256:%s", strings.Repeat("x", 43))
	}
	root := o.Repo
	if root == "" {
		root = "."
	}
	t, err := loadWorkingTree(root)
	if err != nil {
		return nil, err
	}
	var signers []sshsig.Signer
	var opData []byte
	if o.OperatorSigners != "" {
		if opData, err = readLimited(o.OperatorSigners, sshsig.MaxAllowedSignersSize, o.OperatorSigners); err != nil {
			return nil, fmt.Errorf("reading --operator-signers: %v", err)
		}
	} else if opData, err = optionalTrustFile(root, nil, nil, DefaultOperatorSigners, sshsig.MaxAllowedSignersSize); err != nil {
		return nil, err
	}
	if opData != nil {
		if signers, err = sshsig.ParseOperatorSigners(opData); err != nil {
			return nil, fmt.Errorf("operator signers: %v", err)
		}
	}

	res := &SignedByResult{Format: SignedByFormat, Fingerprint: o.Fingerprint, Files: []SignedFile{}}
	whole := func(name, file, kind, ns string, limit int64) error {
		data, err := readLimited(file, limit, name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		armored, err := readLimited(file+".sig", maxSigSize, name+".sig")
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		blob, err := sshsig.Unarmor(armored)
		if err != nil {
			return nil // not a signature: by no key
		}
		sig, err := sshsig.ParseSignature(blob)
		if err != nil || sshsig.Fingerprint(sig.PublicKey) != o.Fingerprint {
			return nil
		}
		_, verr := sshsig.VerifyWith(data, sig, sshsig.Options{Namespace: ns, KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: time.Now(), AtNow: true}, signers)
		res.Files = append(res.Files, SignedFile{Path: name, Kind: kind, Verifies: verr == nil})
		return nil
	}
	polName, polFile := DefaultPolicy, filepath.Join(root, filepath.FromSlash(DefaultPolicy))
	if o.Policy != "" {
		polName, polFile = o.Policy, o.Policy
	}
	if err := whole(polName, polFile, KindPolicy, NSPolicy, policy.MaxSize); err != nil {
		return nil, err
	}
	if err := whole(".sops.yaml", filepath.Join(root, ".sops.yaml"), KindSopsConfig, NSSops, sopsrules.MaxSize); err != nil {
		return nil, err
	}
	for _, p := range t.paths {
		e := t.get(p)
		if e == nil {
			continue
		}
		if strings.HasSuffix(p, acceptSuffix) {
			a, err := approval.Parse(e.data)
			if err != nil {
				continue // not an approval: by no key
			}
			sig, err := sshsig.ParseSignature(a.Signature)
			if err != nil || sshsig.Fingerprint(sig.PublicKey) != o.Fingerprint {
				continue
			}
			_, verr := sshsig.VerifyWith(a.Manifest, sig, sshsig.Options{Namespace: approval.Namespace, Principal: a.AcceptedBy,
				KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: a.AcceptedAt}, signers)
			res.Files = append(res.Files, SignedFile{Path: p, Kind: KindApproval, Verifies: verr == nil})
			continue
		}
		if strings.HasSuffix(p, deletion.Suffix) {
			d, err := deletion.Parse(e.data)
			if err != nil {
				continue // not a deletion approval: by no key
			}
			sig, err := sshsig.ParseSignature(d.Signature)
			if err != nil || sshsig.Fingerprint(sig.PublicKey) != o.Fingerprint {
				continue
			}
			_, verr := sshsig.VerifyWith(d.Manifest, sig, sshsig.Options{Namespace: deletion.Namespace, Principal: d.AcceptedBy,
				KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: d.AcceptedAt}, signers)
			res.Files = append(res.Files, SignedFile{Path: p, Kind: KindApproval, Verifies: verr == nil})
			continue
		}
		if !strings.HasSuffix(p, sealSuffix) {
			continue
		}
		if seal.IsMinted(e.data) {
			m, err := seal.ParseMinted(e.data)
			if err != nil {
				continue
			}
			sig, err := sshsig.ParseSignature(m.Signature)
			if err != nil || sshsig.Fingerprint(sig.PublicKey) != o.Fingerprint {
				continue
			}
			_, verr := sshsig.VerifyWith(m.Manifest, sig, sshsig.Options{Namespace: seal.MintedNamespace, Principal: m.SealedBy,
				KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: m.SealedAt}, signers)
			res.Files = append(res.Files, SignedFile{Path: p, Kind: KindSeal, Verifies: verr == nil})
			continue
		}
		s, err := seal.Parse(e.data)
		if err != nil {
			continue // not a seal: by no key
		}
		sig, err := sshsig.ParseSignature(s.Signature)
		if err != nil || sshsig.Fingerprint(sig.PublicKey) != o.Fingerprint {
			continue
		}
		_, verr := sshsig.VerifyWith(s.Manifest, sig, sshsig.Options{Namespace: seal.Namespace, Principal: s.SealedBy,
			KeyTypes: sshsig.OperatorKeyTypes, SignersFile: sshsig.OperatorSignersName, At: s.SealedAt}, signers)
		res.Files = append(res.Files, SignedFile{Path: p, Kind: KindSeal, Verifies: verr == nil})
	}
	return res, nil
}

// WriteText prints one line per file, then a count.
func (r *SignedByResult) WriteText(w io.Writer) {
	for _, f := range r.Files {
		state := "verifies"
		if !f.Verifies {
			state = "does not verify against the operator signers"
		}
		fmt.Fprintf(w, "  %-11s %s (%s)\n", f.Kind, f.Path, state)
	}
	switch len(r.Files) {
	case 0:
		fmt.Fprintf(w, "Nothing in this repository is signed by %s.\n", r.Fingerprint)
	case 1:
		fmt.Fprintf(w, "1 file is signed by %s.\n", r.Fingerprint)
	default:
		fmt.Fprintf(w, "%d files are signed by %s.\n", len(r.Files), r.Fingerprint)
	}
}

// WriteJSON prints the mintmark-signed-by/v1 document.
func (r *SignedByResult) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
