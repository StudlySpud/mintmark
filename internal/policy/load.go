package policy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// Signature namespaces of the policy and .sops.yaml (contracts: policy format).
const (
	NamespacePolicy = "mintmark-policy/v1"
	NamespaceSops   = "mintmark-sops/v1"
)

// maxSigSize bounds a .sig file; an armored operator signature of any
// accepted type (at most about 5.3 KiB, a hybrid one) is well under it.
const maxSigSize = 16 << 10

// maxSopsSize bounds .sops.yaml as the minter reads it.
const maxSopsSize = 1 << 20

// Signed is who signed one trust file, and its SHA-256.
type Signed struct {
	Path        string
	SHA256      string
	Signer      string // the operator key's principal
	Fingerprint string
}

// Loaded is the trust the minter serves from (data-model.md Loaded trust): the policy and the
// .sops.yaml bound to it, both signed by an operator key, passing F62's checks and F86's hash.
// Close releases the rules.
type Loaded struct {
	Policy   *Policy
	Rules    *sopsrules.Rules
	PolicyAt Signed
	SopsAt   Signed
	Warnings []string // F62 findings of warning severity
}

// Close releases the .sops.yaml rules.
func (l *Loaded) Close() error { return l.Rules.Close() }

// Load reads the policy at policyPath and the .sops.yaml at sopsPath (the policy's
// sops_config_file when sopsPath is empty), with their .sig files, and checks them against the
// operator keys: both signatures, the policy grammar, F62's checks, and F86's hash and
// repository, which must be the repository given (the minter's configuration). It returns
// the loaded trust, or every reason it cannot be loaded, each a sentence naming the file and
// what to do. The serial order against the minter's record is the caller's (research R4).
func Load(policyPath, sopsPath, repository string, signers []sshsig.Signer) (*Loaded, []string) {
	var reasons []string
	fail := func(format string, a ...any) { reasons = append(reasons, fmt.Sprintf(format, a...)) }
	if len(signers) == 0 {
		fail("no operator key is trusted: add one with mintmark operator-key add")
	}

	pData, pSigned, ok := readSigned(policyPath, MaxSize, NamespacePolicy, signers, fail)
	var p *Policy
	if pData != nil {
		var err error
		if p, err = Parse(pData); err != nil {
			fail("%s: %v. Fix the policy, check it with mintmark policy check, and sign it again", policyPath, err)
		} else if err := CheckRepository(p, repository); err != nil {
			fail("%s: %v. Check that the minter's repository setting names this repository", policyPath, err)
		}
	}
	if sopsPath == "" && p != nil {
		sopsPath = p.SopsConfigFile
	}
	if sopsPath == "" {
		if p != nil {
			fail("%s names no sops_config_file and none was given with --sops-config", policyPath)
		}
		return nil, reasons
	}
	sData, sSigned, sOK := readSigned(sopsPath, maxSopsSize, NamespaceSops, signers, fail)
	var rules *sopsrules.Rules
	if sData != nil {
		var err error
		if rules, err = sopsrules.Load(sData); err != nil {
			fail("%s: %v", sopsPath, err)
		}
	}
	var warnings []string
	if p != nil && sData != nil {
		if err := CheckSopsConfig(p, sData); err != nil {
			fail("%s: %v", sopsPath, err)
		}
	}
	if p != nil && rules != nil {
		for _, f := range Check(p, rules) {
			if f.Severity == SeverityError {
				fail("%s fails policy check: %s", policyPath, f.String())
			} else {
				warnings = append(warnings, f.String())
			}
		}
	}
	if len(reasons) > 0 || !ok || !sOK || p == nil || rules == nil {
		if rules != nil {
			_ = rules.Close()
		}
		return nil, reasons
	}
	pSigned.Path, sSigned.Path = policyPath, sopsPath
	return &Loaded{Policy: p, Rules: rules, PolicyAt: pSigned, SopsAt: sSigned, Warnings: warnings}, nil
}

// readSigned reads a file and its .sig and verifies the signature in namespace ns. data is
// returned whenever the file could be read, so its grammar can still be reported; ok is true
// only when the signature is valid.
func readSigned(path string, max int64, ns string, signers []sshsig.Signer, fail func(string, ...any)) (data []byte, s Signed, ok bool) {
	data, err := readLimited(path, max)
	if err != nil {
		fail("cannot read %s: %v", path, err)
		return nil, s, false
	}
	s.SHA256 = SHA256(data)
	armored, err := readLimited(path+".sig", maxSigSize)
	if errors.Is(err, os.ErrNotExist) {
		fail("%s has no signature: %s.sig is missing. Sign it with mintmark sign", path, path)
		return data, s, false
	}
	if err != nil {
		fail("cannot read %s.sig: %v", path, err)
		return data, s, false
	}
	if len(signers) == 0 {
		return data, s, false
	}
	e, err := verify(data, armored, ns, signers)
	if err != nil {
		fail("%s.sig is not a valid operator signature: %v. Sign %s again with a key in the operator keys", path, err, path)
		return data, s, false
	}
	s.Signer, s.Fingerprint = e.Principals[0], sshsig.Fingerprint(e.PublicKey)
	return data, s, true
}

func verify(data, armored []byte, ns string, signers []sshsig.Signer) (*sshsig.Signer, error) {
	blob, err := sshsig.Unarmor(armored)
	if err != nil {
		return nil, err
	}
	sig, err := sshsig.ParseSignature(blob)
	if err != nil {
		return nil, err
	}
	return sshsig.VerifyWith(data, sig, sshsig.Options{Namespace: ns, KeyTypes: sshsig.OperatorKeyTypes,
		SignersFile: sshsig.OperatorSignersName, At: time.Now(), AtNow: true}, signers)
}

// readLimited reads a regular file of at most max bytes.
func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return data, nil
}
