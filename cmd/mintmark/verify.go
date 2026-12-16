package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/StudlySpud/mintmark/internal/verify"
)

func init() {
	subcommands["verify"] = runVerify
}

const verifyUsage = `usage: mintmark verify [--base <ref> --repository <owner/name>] [--allowed-signers <file>] [--operator-signers <file>]
                       [--policy <file>] [--allow-classic-recipients]
                       [--json] [--repo <dir>] [--] [<path> ...]
       mintmark verify --staged [--base <ref> --repository <owner/name>] [--allowed-signers <file>]
                       [--operator-signers <file>] [--policy <file>] [--allow-classic-recipients]
                       [--json] [--repo <dir>]
       mintmark verify --signed-by <fingerprint> [--operator-signers <file>] [--policy <file>]
                       [--json] [--repo <dir>]`

// errGivenTwice is the error a flag given more than once reports.
var errGivenTwice = errors.New("given more than once")

// onceString is a string flag that may be given at most once.
type onceString struct {
	value string
	set   bool
}

func (s *onceString) String() string { return s.value }
func (s *onceString) Set(v string) error {
	if s.set {
		return errGivenTwice
	}
	s.value, s.set = v, true
	return nil
}

// onceBool is a boolean flag that may be given at most once.
type onceBool struct {
	value bool
	set   bool
}

func (b *onceBool) String() string   { return strconv.FormatBool(b.value) }
func (b *onceBool) IsBoolFlag() bool { return true }
func (b *onceBool) Set(v string) error {
	if b.set {
		return errGivenTwice
	}
	val, err := strconv.ParseBool(v)
	if err != nil {
		return err
	}
	b.value, b.set = val, true
	return nil
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var repo, base, repository, allowedSigners, operatorSigners, policyFile, signedBy onceString
	var allowClassic, jsonOut, staged onceBool
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&base, "base", "CI mode: compare with this ref and read trust files from it")
	fs.Var(&repository, "repository", "the repository being checked, as CI names it; the policy must name it. Required with --base")
	fs.Var(&allowedSigners, "allowed-signers", "the minter's public keys")
	fs.Var(&operatorSigners, "operator-signers", "the operator's public keys")
	fs.Var(&policyFile, "policy", "the policy to check; default .mintmark/policy.yaml (MINTMARK_POLICY is not read)")
	fs.Var(&allowClassic, "allow-classic-recipients", "accept classic X25519 recipients")
	fs.Var(&jsonOut, "json", "machine-readable output")
	fs.Var(&signedBy, "signed-by", "list what the key with this fingerprint signed")
	fs.Var(&staged, "staged", "check the files staged for the next commit (Git's index), not the working tree")

	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "mintmark verify: %s\n%s\n", fmt.Sprintf(format, a...), verifyUsage)
		return exitCannotRun
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stdout, verifyUsage)
			return exitCannotRun
		}
		return usageErr("%s", flagError(err))
	}
	paths := fs.Args()
	terminated := len(args) > len(paths) && args[len(args)-len(paths)-1] == "--"
	if !terminated {
		for _, p := range paths {
			if strings.HasPrefix(p, "-") {
				return usageErr("flag %s comes after a path: flags must come first", p)
			}
		}
	}

	if staged.value {
		switch {
		case signedBy.set:
			return usageErr("--staged and --signed-by cannot be used together")
		case len(paths) > 0:
			return usageErr("--staged checks the whole index: it takes no paths")
		}
	}

	if signedBy.set {
		switch {
		case base.set || repository.set || allowedSigners.set || allowClassic.set:
			return usageErr("--signed-by lists files: it takes only --operator-signers, --policy, --json and --repo")
		case len(paths) > 0:
			return usageErr("--signed-by takes no paths: it lists the whole repository")
		}
		res, err := verify.ListSignedBy(verify.SignedByOptions{Repo: repo.value, Fingerprint: signedBy.value,
			Policy: policyFile.value, OperatorSigners: operatorSigners.value})
		if err != nil {
			fmt.Fprintf(stderr, "mintmark verify: %v\n", err)
			return exitCannotRun
		}
		if jsonOut.value {
			if err := res.WriteJSON(stdout); err != nil {
				fmt.Fprintf(stderr, "mintmark verify: %v\n", err)
				return exitCannotRun
			}
		} else {
			res.WriteText(stdout)
		}
		return 0
	}

	if base.set && base.value == "" {
		return usageErr("--base needs a ref, such as origin/main")
	}

	v := verify.Run(verify.Options{
		Repo:            repo.value,
		Base:            base.value,
		Repository:      repository.value,
		Paths:           paths,
		AllowedSigners:  allowedSigners.value,
		OperatorSigners: operatorSigners.value,
		AllowClassic:    allowClassic.value,
		Policy:          policyFile.value,
		Staged:          staged.value,
	})
	for _, n := range v.Notes {
		fmt.Fprintln(stderr, n)
	}
	if jsonOut.value {
		if err := v.WriteJSON(stdout); err != nil {
			fmt.Fprintf(stderr, "mintmark verify: %v\n", err)
			return exitCannotRun
		}
	} else {
		v.WriteText(stdout, stderr)
	}
	return v.ExitCode()
}
