package operator

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/sshsig"
	"github.com/StudlySpud/mintmark/internal/verify"
)

// Namespaces of the policy's and .sops.yaml's signatures (F39, F42).
const (
	NSPolicy = verify.NSPolicy
	NSSops   = verify.NSSops
)

// OperatorSignersFile is the repository's operator signers (F70).
const OperatorSignersFile = ".mintmark/operator_signers"

// PolicyCheckOptions are policy check's flags.
type PolicyCheckOptions struct {
	Repo, Policy, SopsConfig string
	OperatorSigners, DataDir string
}

// PolicyCheck runs mintmark policy check (F62, FR-003 to FR-006): the policy's grammar and
// checks against .sops.yaml, then, given operator keys, both signatures. It reports every
// finding and returns the exit status.
func PolicyCheck(io *IO, o PolicyCheckOptions) int {
	repo, err := Repo(o.Repo)
	if err != nil {
		return report(io, err)
	}
	policyPath := PolicyPath(io, repo, o.Policy)
	sopsPath := o.SopsConfig
	if sopsPath == "" {
		sopsPath = filepath.Join(repo, ".sops.yaml")
	}
	ok, err := CheckPolicyFiles(io, policyPath, sopsPath)
	if err != nil {
		return report(io, err)
	}

	signersPath, from := o.OperatorSigners, "from --operator-signers"
	switch {
	case o.DataDir != "":
		signersPath, from = filepath.Join(o.DataDir, "operator_signers"), "from --data-dir"
	case signersPath == "":
		signersPath, from = filepath.Join(repo, filepath.FromSlash(OperatorSignersFile)), "the repository's"
		if _, err := os.Stat(signersPath); errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(io.Stdout, "\nsignatures not checked: no operator keys (give --operator-signers or --data-dir, or add .mintmark/operator_signers).")
			return exitFor(ok)
		}
	}
	signers, err := loadOperatorSigners(signersPath)
	if err != nil {
		return report(io, err)
	}
	fmt.Fprintf(io.Stdout, "\noperator keys: %s (%s)\n", signersPath, from)
	for _, f := range []struct{ path, ns string }{{policyPath, NSPolicy}, {sopsPath, NSSops}} {
		if !CheckFileSignature(io, f.path, f.ns, signers) {
			ok = false
		}
	}
	return exitFor(ok)
}

func exitFor(ok bool) int {
	if ok {
		return ExitOK
	}
	return ExitFailed
}

// report prints a command's error and returns its exit status.
func report(io *IO, err error) int {
	fmt.Fprintln(io.Stderr, err)
	return ExitCode(err)
}

// loadOperatorSigners reads an operator signers file; one that is missing or does not parse
// stops the command (exit 2).
func loadOperatorSigners(path string) ([]sshsig.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, CannotRun("cannot read the operator keys: %v", err)
	}
	ss, err := sshsig.ParseOperatorSigners(data)
	if err != nil {
		return nil, CannotRun("%s: %v", path, err)
	}
	return ss, nil
}

// CheckPolicyFiles parses the policy and applies every check against the .sops.yaml at
// sopsPath, printing the hosts and every finding. ok is false when the policy fails its grammar
// or a check; err (exit 2) when either file cannot be read or .sops.yaml cannot be loaded.
func CheckPolicyFiles(io *IO, policyPath, sopsPath string) (ok bool, err error) {
	data, err := os.ReadFile(policyPath)
	if err != nil {
		return false, CannotRun("cannot read the policy: %v", err)
	}
	sopsData, err := os.ReadFile(sopsPath)
	if err != nil {
		return false, CannotRun("cannot read .sops.yaml: %v", err)
	}
	return CheckPolicyData(io, policyPath, data, sopsPath, sopsData)
}

// CheckPolicyData is CheckPolicyFiles on policy and .sops.yaml text already read, such as the
// policy as mintmark sign is about to write it. Besides F62's checks it applies F86's binding:
// .sops.yaml must be the file whose hash the policy names.
func CheckPolicyData(io *IO, policyPath string, data []byte, sopsPath string, sopsData []byte) (ok bool, err error) {
	if len(data) > policy.MaxSize {
		return false, CannotRun("%s is larger than 1 MiB", policyPath)
	}
	rules, err := sopsrules.Load(sopsData)
	if err != nil {
		return false, CannotRun("%s: %v", sopsPath, err)
	}
	defer rules.Close()
	fmt.Fprintf(io.Stdout, ".sops.yaml: %s\n", sopsPath)

	p, err := policy.Parse(data)
	if err != nil {
		fmt.Fprintf(io.Stdout, "error: %s: %v. Fix the policy; nothing is guessed or repaired.\n", policyPath, err)
		return false, nil
	}
	fmt.Fprintf(io.Stdout, "repository: %s\nserial: %d\n", p.Repository, p.Serial)
	fmt.Fprintln(io.Stdout, "\nhosts:")
	for _, l := range policy.Describe(p, rules) {
		fmt.Fprintln(io.Stdout, "  "+l)
	}
	fs := policy.Check(p, rules)
	hashErr := policy.CheckSopsConfig(p, sopsData)
	if len(fs) > 0 || hashErr != nil {
		fmt.Fprintln(io.Stdout)
	}
	for _, f := range fs {
		fmt.Fprintln(io.Stdout, f.String())
	}
	e, w := fs.Count()
	if hashErr != nil {
		fmt.Fprintf(io.Stdout, "error: F86: %v\n", hashErr)
		e++
	}
	fmt.Fprintf(io.Stdout, "\npolicy check: %s, %s\n", plural(e, "error"), plural(w, "warning"))
	return e == 0, nil
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// CheckFileSignature checks <path>.sig, a signature over the whole file at path in namespace
// ns, against the operator keys, printing whether it is valid and, if so, the name and
// fingerprint of the entry that signed it (F41, F42, F85). Key validity is checked at the
// current time: the file carries no signed time.
func CheckFileSignature(io *IO, path, ns string, signers []sshsig.Signer) bool {
	sigPath := path + ".sig"
	label := filepath.Base(sigPath)
	armored, err := os.ReadFile(sigPath)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(io.Stdout, "%s: missing. Sign %s with mintmark sign once policy check passes.\n", label, path)
		return false
	}
	verr := err
	var e *sshsig.Signer
	if verr == nil {
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			verr = rerr
		} else {
			e, verr = verifyFile(data, armored, ns, signers)
		}
	}
	if verr != nil {
		fmt.Fprintf(io.Stdout, "%s: invalid: %v. Re-sign %s with mintmark sign, with a key in the operator keys.\n", label, verr, path)
		return false
	}
	fmt.Fprintf(io.Stdout, "%s: valid, signed by %s (%s)\n", label, e.Principals[0], sshsig.Fingerprint(e.PublicKey))
	return true
}

func verifyFile(data, armored []byte, ns string, signers []sshsig.Signer) (*sshsig.Signer, error) {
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
