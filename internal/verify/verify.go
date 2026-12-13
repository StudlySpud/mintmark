// Package verify implements mintmark verify: every check of
// specs/001-receipt-verify-ci/contracts/verify-cli.md, in order, stopping at the first failure.
// It never decrypts, never reads a private key and never makes a network connection (F15).
package verify

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/StudlySpud/mintmark/internal/gitread"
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
	Base           string   // --base: compare with this ref, and read trust files from it (F59)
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

// Base is the commit a CI-mode run compared with.
type Base struct {
	Ref    string `json:"ref"`
	Commit string `json:"commit"`
}

// Verdict is the outcome of a run (data-model.md Verdict).
type Verdict struct {
	Result        string
	Failure       *Failure
	RotationCheck string
	Counts        Counts
	Base          *Base    // nil without --base
	Changes       []Change // nil without --base, or when a check before rotation failed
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
	// The repository is a whole Git checkout: its working tree is listed relative to root and the
	// base from the checkout's top, so the two must be the same directory.
	top, err := gitread.TopLevel(root)
	if err != nil {
		var gerr *gitread.Error
		if errors.As(err, &gerr) {
			return gitError(err)
		}
		return usageError("%s is not a Git checkout (verify reads the files Git would commit)", root)
	}
	if same, err := sameDir(root, top); err != nil {
		return usageError("%v", err)
	} else if !same {
		return usageError("%s is inside the Git checkout %s, not its top: give --repo the top of the checkout", root, top)
	}

	var base *gitread.Commit
	var baseTree *tree
	if opts.Base != "" {
		if base, err = gitread.Open(root, opts.Base); err != nil {
			return gitError(err)
		}
		if baseTree, err = loadCommitTree(base); err != nil {
			return gitError(err)
		}
	}

	sopsYAML, err := trustFile(root, baseTree, opts.Base, ".sops.yaml", sopsrules.MaxSize)
	if err != nil {
		return usageError("%v", err)
	}
	rules, err := sopsrules.Load(sopsYAML)
	if err != nil {
		return usageError("%v", err)
	}
	defer rules.Close()

	var signersData []byte
	if opts.AllowedSigners == "" {
		if signersData, err = trustFile(root, baseTree, opts.Base, DefaultAllowedSigners, sshsig.MaxAllowedSignersSize); err != nil {
			return usageError("%v (or give --allowed-signers)", err)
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

	c := &checker{tree: t, scope: scope, rules: rules, signers: signers, allowClassic: opts.AllowClassic,
		base: baseTree, baseCommit: base, baseRef: opts.Base}
	v := &Verdict{Result: ResultVerified, RotationCheck: "skipped"}
	if base != nil {
		v.Base = &Base{Ref: base.Ref(), Commit: base.ID()}
	}
	if f := c.run(); f != nil {
		v.Result, v.Failure = ResultFailed, f
	}
	if c.rotationRan {
		v.RotationCheck = "done"
	}
	v.Counts = c.counts
	v.Changes = c.changes
	return v
}

// trustFile reads a trust file: from the base commit with --base, so that a change cannot vouch
// for itself (F59), otherwise from the working tree.
func trustFile(root string, base *tree, ref, rel string, limit int64) ([]byte, error) {
	if base == nil {
		data, err := readTrustFile(root, rel, limit)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("no %s in %s: run verify from the repository root, or give --repo", rel, root)
		}
		if err != nil {
			return nil, fmt.Errorf("reading %s: %v", rel, err)
		}
		return data, nil
	}
	e := base.files[rel]
	switch {
	case e == nil:
		return nil, fmt.Errorf("no %s at --base %s", rel, ref)
	case e.symlink:
		return nil, fmt.Errorf("%s at --base %s is a symbolic link; it must be a regular file", rel, ref)
	case int64(len(e.data)) > limit:
		return nil, fmt.Errorf("%s at --base %s is larger than %d KiB", rel, ref, limit>>10)
	}
	return e.data, nil
}

// gitError turns a failure to read the base into a could-not-run verdict, keeping git's hint.
func gitError(err error) *Verdict {
	v := usageError("%v", err)
	var gerr *gitread.Error
	if errors.As(err, &gerr) {
		v.Failure.Hint = gerr.Hint
	}
	return v
}

// sameDir reports whether two paths name the same directory, after resolving symlinks.
func sameDir(a, b string) (bool, error) {
	fa, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(fa, fb), nil
}
