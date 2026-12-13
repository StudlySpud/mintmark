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

const verifyUsage = `usage: mintmark verify [--base <ref>] [--allowed-signers <file>] [--operator-signers <file>]
                       [--policy <file>] [--allow-classic-recipients]
                       [--json] [--repo <dir>] [--] [<path> ...]`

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
	var repo, base, allowedSigners, operatorSigners, policyFile onceString
	var allowClassic, jsonOut onceBool
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&base, "base", "CI mode: compare with this ref and read trust files from it (F59)")
	fs.Var(&allowedSigners, "allowed-signers", "the minter's public keys")
	fs.Var(&operatorSigners, "operator-signers", "the operator's public keys")
	fs.Var(&policyFile, "policy", "the policy to check; default .mintmark/policy.yaml (MINTMARK_POLICY is not read)")
	fs.Var(&allowClassic, "allow-classic-recipients", "accept classic X25519 recipients (F66)")
	fs.Var(&jsonOut, "json", "machine-readable output")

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

	if base.set && base.value == "" {
		return usageErr("--base needs a ref, such as origin/main")
	}

	v := verify.Run(verify.Options{
		Repo:            repo.value,
		Base:            base.value,
		Paths:           paths,
		AllowedSigners:  allowedSigners.value,
		OperatorSigners: operatorSigners.value,
		AllowClassic:    allowClassic.value,
		Policy:          policyFile.value,
	})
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
