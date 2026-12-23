// Package verify implements mintmark verify: every check of
// docs/reference/verify.md, in order, stopping at the first failure.
// It never decrypts, never reads a private key and never makes a network connection (F15).
package verify

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/policy"
	mintsigners "github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// Check ids, in the order they run.
const (
	CheckUsage        = "usage" // could not run (exit 2)
	CheckEnvPlaintext = "env-plaintext"
	CheckTrustFiles   = "trust-files"
	// CheckOperatorSignatures is check 8: .sops.yaml and the policy are signed by an operator
	// key in use, and the policy passes policy check (F14, F42, F43).
	CheckOperatorSignatures = "operator-signatures"
	CheckLineEndings        = "line-endings"
	CheckPairing            = "pairing"
	CheckReceipt            = "receipt"
	CheckSeal               = "seal"
	CheckApproval           = "approval"
	CheckDeletion           = "deletion"
	CheckSignature          = "signature"
	CheckParse              = "parse"
	CheckContentHash        = "content-hash"
	CheckRecipients         = "recipients"
	CheckNames              = "names"
	CheckDuplicates         = "duplicates"
	// CheckIndex is check 11: every secrets index lists exactly the secret files under its
	// folder, with their current content hashes (F81).
	CheckIndex    = "index"
	CheckRotation = "rotation"
)

// Results.
const (
	ResultVerified = "verified"
	ResultFailed   = "failed"
	ResultError    = "error"
)

// DefaultAllowedSigners is where the repository keeps the minter's public keys (FR-010a).
const DefaultAllowedSigners = ".mintmark/allowed_signers"

// DefaultOperatorSigners is where the repository keeps the operator's public keys (FR-012).
const DefaultOperatorSigners = ".mintmark/operator_signers"

// Operator check states (data-model.md Verdict.OperatorCheck).
const (
	OperatorCheckDone    = "done"
	OperatorCheckSkipped = "skipped"
)

// Options are the verifier's inputs.
type Options struct {
	Repo string // repository root
	Base string // --base: compare with this ref, and read trust files from it
	// Repository is --repository: the repository CI is checking, from outside the change (such
	// as $GITHUB_REPOSITORY). The policy must name it (F86). Required with Base.
	Repository     string
	Paths          []string // narrow checks 1 to 6 and 10 to these; empty means everything
	AllowedSigners string   // a file outside the repository; empty means DefaultAllowedSigners
	// OperatorSigners is a file outside the repository; empty means DefaultOperatorSigners, and
	// without that file the operator check is skipped (FR-012, FR-013).
	OperatorSigners string
	AllowClassic    bool // --allow-classic-recipients
	// Policy is --policy: the policy check 8 checks, with its signature at Policy+".sig". Empty
	// means DefaultPolicy when present. MINTMARK_POLICY is never read here (FR-006).
	Policy string
	// Host is render's host mode (research R7): trust only from AllowedSigners and
	// OperatorSigners, both required and outside the repository; no Base. Verdict.Secrets then
	// lists the verified secret files in scope.
	Host bool
	// Staged is --staged: check the files in Git's index, the next commit, rather than the
	// working tree, reading their content from the object store (issue #11). With Base the
	// change is base to index. Takes no Paths.
	Staged bool
}

// DefaultPolicy is where the policy lives in an integrating repository (F38).
const DefaultPolicy = ".mintmark/policy.yaml"

// SignedBy names who signed .sops.yaml or the policy, for the output (F85).
type SignedBy struct {
	File        string `json:"file"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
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
	Seals       int `json:"seals"`
	Approvals   int `json:"approvals"`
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
	OperatorCheck string // OperatorCheckDone, or OperatorCheckSkipped with no operator signers
	Counts        Counts
	Base          *Base      // nil without --base
	Changes       []Change   // nil without --base, or when a check before rotation failed
	Signatures    []SignedBy // check 8's signers, in the order checked
	Warnings      []string   // policy check warnings: printed, never failing
	// TrustChanges are the trust files this change alters that were accepted because an
	// operator key from the base signed them (F59): nil without --base.
	TrustChanges []string
	// Secrets are the secret files in scope, verified, in host mode only (render).
	Secrets []HostSecret
	// Deletions are every verified deletion approval in the repository, in host mode only: render
	// retires the ledger entries they match (research R10).
	Deletions []HostDeletion
	// Notes are said on stderr, whatever the output format: today only that --base HEAD had no
	// commit to compare with in staged mode.
	Notes []string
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
	return &Verdict{Result: ResultError, RotationCheck: "skipped", OperatorCheck: OperatorCheckSkipped,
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

	if opts.Host {
		switch {
		case opts.Base != "":
			return usageError("host mode compares with no base")
		case opts.AllowedSigners == "" || opts.OperatorSigners == "":
			return usageError("host mode needs the pinned allowed_signers and operator_signers files")
		}
		for _, f := range []string{opts.AllowedSigners, opts.OperatorSigners} {
			if inside, err := insideDir(top, f); err != nil {
				return usageError("%v", err)
			} else if inside {
				return usageError("%s is inside the repository: on a host, trust is read only from files the operator pinned outside it", f)
			}
		}
	}
	var notes []string
	if opts.Staged {
		switch {
		case opts.Host:
			return usageError("host mode reads the checkout, not the index")
		case len(opts.Paths) > 0:
			return usageError("--staged checks the whole index: it takes no paths")
		}
		// A pre-commit hook runs --base HEAD, and a repository's first commit has no HEAD yet.
		if opts.Base == "HEAD" {
			unborn, err := gitread.Unborn(root)
			if err != nil {
				return gitError(err)
			}
			if unborn {
				opts.Base = ""
				notes = append(notes, "mintmark verify: no commits yet, so --base HEAD has nothing to compare with: checking the index with no base")
			}
		}
	}
	switch {
	case opts.Base != "" && opts.Repository == "":
		return usageError("--base needs --repository, the repository CI is checking, such as --repository \"$GITHUB_REPOSITORY\":\na signed policy names its repository, so one copied from another repository is refused")
	case opts.Repository != "" && !policy.ValidRepository(opts.Repository):
		return usageError("--repository %q is not a repository name such as acme/app", opts.Repository)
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

	var staged *tree
	if opts.Staged {
		if staged, err = loadStagedTree(root); err != nil {
			return gitError(err)
		}
	}

	sopsYAML, err := trustFile(root, staged, baseTree, opts.Base, ".sops.yaml", sopsrules.MaxSize)
	if err != nil {
		return usageError("%v", err)
	}

	var signersData []byte
	noMinter := opts.AllowedSigners == "" && base == nil && beforeMinter(root, staged)
	switch {
	case noMinter: // no key is trusted for receipts; refused below if there is one
	case opts.AllowedSigners == "":
		if signersData, err = trustFile(root, staged, baseTree, opts.Base, DefaultAllowedSigners, sshsig.MaxAllowedSignersSize); err != nil {
			return usageError("%v (or give --allowed-signers)", err)
		}
	default:
		signersData, err = readLimited(opts.AllowedSigners, sshsig.MaxAllowedSignersSize, opts.AllowedSigners)
		if err != nil {
			return usageError("reading --allowed-signers: %v", err)
		}
	}
	var signers []sshsig.Signer
	if !noMinter {
		if signers, err = sshsig.ParseAllowedSigners(signersData); err != nil {
			return usageError("%v", err)
		}
	}

	var opSigners []sshsig.Signer
	opCheck := OperatorCheckSkipped
	var opData []byte
	if opts.OperatorSigners != "" {
		if opData, err = readLimited(opts.OperatorSigners, sshsig.MaxAllowedSignersSize, opts.OperatorSigners); err != nil {
			return usageError("reading --operator-signers: %v", err)
		}
	} else if opData, err = optionalTrustFile(root, staged, baseTree, DefaultOperatorSigners, sshsig.MaxAllowedSignersSize); err != nil {
		return usageError("%v", err)
	}
	if opData != nil {
		if opSigners, err = sshsig.ParseOperatorSigners(opData); err != nil {
			return usageError("operator signers: %v", err)
		}
		opCheck = OperatorCheckDone
		if both := mintsigners.Overlap(signers, opSigners); len(both) > 0 {
			return usageError("the key %s is in both the minter's allowed_signers and the operator signers. A minter key and an operator key are never the same key (invariant 7): remove it from one of them", strings.Join(both, ", "))
		}
	}

	// A change to .sops.yaml signed by a base operator key is the operator's own: check 4 then
	// uses it, and the base's is kept for F82's hint (FR-014).
	var baseSops []byte
	if baseTree != nil && opSigners != nil {
		if now, ok := signedWorking(root, staged, ".sops.yaml", NSSops, sopsrules.MaxSize, opSigners); ok && !bytes.Equal(now, sopsYAML) {
			baseSops, sopsYAML = sopsYAML, now
		}
	}
	rules, err := sopsrules.Load(sopsYAML)
	if err != nil {
		return usageError("%v", err)
	}
	defer rules.Close()
	var baseRules *sopsrules.Rules
	if baseSops != nil {
		if baseRules, err = sopsrules.Load(baseSops); err == nil {
			defer baseRules.Close()
		}
	}

	pol, err := loadPolicy(root, staged, opts.Policy)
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

	t := staged
	if t == nil {
		if t, err = loadWorkingTree(root); err != nil {
			return usageError("%v", err)
		}
	}

	if noMinter {
		for p := range t.files {
			if strings.HasSuffix(p, receiptSuffix) {
				return usageError("no %s in %s, and there are receipts to check: add the line\nmintmark signing-key show prints on the minter's host (or give --allowed-signers)", DefaultAllowedSigners, root)
			}
		}
		notes = append(notes, "no "+DefaultAllowedSigners+" yet, and no receipts to check: add the minter's key once it runs")
	}

	c := &checker{tree: t, scope: scope, rules: rules, signers: signers, opSigners: opSigners, opCheck: opCheck,
		allowClassic: opts.AllowClassic, base: baseTree, baseCommit: base, baseRef: opts.Base,
		policy: pol, baseRules: baseRules, repository: opts.Repository}
	v := &Verdict{Result: ResultVerified, RotationCheck: "skipped", OperatorCheck: opCheck, Notes: notes}
	if base != nil {
		v.Base = &Base{Ref: base.Ref(), Commit: base.ID()}
	}
	if f := c.run(); f != nil {
		v.Result, v.Failure = ResultFailed, f
	} else if opts.Host {
		v.Secrets = c.hostSecrets()
		v.Deletions = c.hostDeletions()
	}
	if c.rotationRan {
		v.RotationCheck = "done"
	}
	v.Counts = c.counts
	v.Changes = c.changes
	v.Signatures = c.signedBy
	v.Warnings = c.warnings
	// Only a completed trust-file check can say which trust files were accepted; an earlier
	// failure leaves it unknown (null), never "none".
	if base != nil && c.trustChecked {
		v.TrustChanges = append([]string{}, c.signedTrust...)
	}
	return v
}

// InsideDir reports whether the file at p, symlinks resolved, lies inside dir.
func InsideDir(dir, p string) (bool, error) { return insideDir(dir, p) }

// insideDir reports whether the file at p, symlinks resolved, lies inside dir.
func insideDir(dir, p string) (bool, error) {
	d, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false, err
	}
	a, err := filepath.Abs(p)
	if err != nil {
		return false, err
	}
	if r, err := filepath.EvalSymlinks(a); err == nil {
		a = r
	} else if r, err := filepath.EvalSymlinks(filepath.Dir(a)); err == nil {
		a = filepath.Join(r, filepath.Base(a))
	}
	rel, err := filepath.Rel(d, a)
	if err != nil {
		return false, nil
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))), nil
}

// beforeMinter reports whether the repository is between the operator's first signature and the
// minter's first start: it holds operator signers and has no allowed_signers. Verify then trusts
// no minter key at all, and runs only while there is no receipt.
func beforeMinter(root string, staged *tree) bool {
	_, err := readWorkFile(root, staged, DefaultAllowedSigners, sshsig.MaxAllowedSignersSize)
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	_, err = readWorkFile(root, staged, DefaultOperatorSigners, sshsig.MaxAllowedSignersSize)
	return err == nil
}

// trustFile reads a trust file: from the base commit with --base, so that a change cannot vouch
// for itself (F59), otherwise from the working tree, or the index with --staged.
func trustFile(root string, staged, base *tree, ref, rel string, limit int64) ([]byte, error) {
	if base == nil {
		data, err := readWorkFile(root, staged, rel, limit)
		if errors.Is(err, fs.ErrNotExist) && staged != nil {
			return nil, fmt.Errorf("no %s in the index: stage it (git add %s), or give --repo", rel, rel)
		}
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

// optionalTrustFile reads a trust file that may be absent, from the base with one (F59): nil
// when it does not exist there.
func optionalTrustFile(root string, staged, base *tree, rel string, limit int64) ([]byte, error) {
	if base == nil {
		data, err := readWorkFile(root, staged, rel, limit)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading %s: %v", rel, err)
		}
		return data, nil
	}
	e := base.files[rel]
	switch {
	case e == nil:
		return nil, nil
	case e.symlink:
		return nil, fmt.Errorf("%s at the base is a symbolic link; it must be a regular file", rel)
	case int64(len(e.data)) > limit:
		return nil, fmt.Errorf("%s at the base is larger than %d KiB", rel, limit>>10)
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
