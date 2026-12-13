// Package verify implements mintmark verify: every check of
// specs/001-receipt-verify-ci/contracts/verify-cli.md, in order, stopping at the first failure.
// It never decrypts, never reads a private key and never makes a network connection (F15).
package verify

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// Check ids, in the order they run.
const (
	CheckUsage        = "usage" // could not run (exit 2)
	CheckEnvPlaintext = "env-plaintext"
	CheckTrustFiles   = "trust-files"
	CheckLineEndings  = "line-endings"
	CheckPairing      = "pairing"
	CheckReceipt      = "receipt"
	CheckSignature    = "signature"
	CheckParse        = "parse"
	CheckContentHash  = "content-hash"
	CheckRecipients   = "recipients"
	CheckNames        = "names"
	CheckDuplicates   = "duplicates"
	CheckRotation     = "rotation"
)

// Results.
const (
	ResultVerified = "verified"
	ResultFailed   = "failed"
	ResultError    = "error"
)

// DefaultAllowedSigners is where the repository keeps the minter's public keys (FR-010a).
const DefaultAllowedSigners = ".mintmark/allowed_signers"

// Options are the verifier's inputs.
type Options struct {
	Repo           string   // repository root
	Paths          []string // narrow checks 1 to 6 and 10 to these; empty means everything
	AllowedSigners string   // a file outside the repository; empty means DefaultAllowedSigners
	AllowClassic   bool     // --allow-classic-recipients (F66)
}

// Failure is the first check that failed.
type Failure struct {
	Check   string `json:"check"`
	Path    string `json:"path"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

// Counts are what was checked.
type Counts struct {
	SecretFiles int `json:"secret_files"`
	Receipts    int `json:"receipts"`
}

// Verdict is the outcome of a run (data-model.md Verdict).
type Verdict struct {
	Result        string
	Failure       *Failure
	RotationCheck string
	Counts        Counts
}

// ExitCode is the process exit status for the verdict (FR-016).
func (v *Verdict) ExitCode() int {
	switch v.Result {
	case ResultVerified:
		return 0
	case ResultFailed:
		return 1
	}
	return 2
}

func usageError(format string, a ...any) *Verdict {
	return &Verdict{Result: ResultError, RotationCheck: "skipped",
		Failure: &Failure{Check: CheckUsage, Message: fmt.Sprintf(format, a...)}}
}

// Run verifies the repository.
func Run(opts Options) *Verdict {
	root := opts.Repo
	if root == "" {
		root = "."
	}
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		return usageError("%s is not a directory", root)
	}

	sopsYAML, err := readTrustFile(root, ".sops.yaml", sopsrules.MaxSize)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return usageError("no .sops.yaml in %s: run verify from the repository root, or give --repo", root)
		}
		return usageError("reading .sops.yaml: %v", err)
	}
	rules, err := sopsrules.Load(sopsYAML)
	if err != nil {
		return usageError("%v", err)
	}
	defer rules.Close()

	var signersData []byte
	if opts.AllowedSigners == "" {
		signersData, err = readTrustFile(root, DefaultAllowedSigners, sshsig.MaxAllowedSignersSize)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return usageError("no %s in the repository, and no --allowed-signers given", DefaultAllowedSigners)
			}
			return usageError("reading %s: %v", DefaultAllowedSigners, err)
		}
	} else {
		signersData, err = readLimited(opts.AllowedSigners, sshsig.MaxAllowedSignersSize, opts.AllowedSigners)
		if err != nil {
			return usageError("reading --allowed-signers: %v", err)
		}
	}
	signers, err := sshsig.ParseAllowedSigners(signersData)
	if err != nil {
		return usageError("%v", err)
	}

	var scope []string
	for _, arg := range opts.Paths {
		p, err := cleanPath(root, arg)
		if err != nil {
			return usageError("%v", err)
		}
		scope = append(scope, p)
	}

	t, err := loadWorkingTree(root)
	if err != nil {
		return usageError("%v", err)
	}

	c := &checker{tree: t, scope: scope, rules: rules, signers: signers, allowClassic: opts.AllowClassic}
	v := &Verdict{Result: ResultVerified, RotationCheck: "skipped"}
	if f := c.run(); f != nil {
		v.Result, v.Failure = ResultFailed, f
	}
	v.Counts = c.counts
	return v
}
