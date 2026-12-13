package main

import (
	"flag"
	"io"

	"github.com/StudlySpud/mintmark/internal/operator"
)

func init() {
	subcommands["sign"] = runSign
}

const signUsage = `usage: mintmark sign [--repo <dir>] [--policy <file>] [--key <file>] [--operator-signers <file>]
                     [--yes | --dry-run] <file> ...

Signs the policy and .sops.yaml with the operator key (--key or MINTMARK_OPERATOR_KEY), after
policy check passes. Runbook: docs/operator-guide.md, "First setup".`

func runSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark sign", flag.ContinueOnError)
	var repo, pol, key, opSigners onceString
	var yes, dryRun onceBool
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&pol, "policy", "the policy file")
	fs.Var(&key, "key", "the operator key, passed to ssh-keygen")
	fs.Var(&opSigners, "operator-signers", "operator keys, to name the signer")
	fs.Var(&yes, "yes", "do not ask for confirmation")
	fs.Var(&dryRun, "dry-run", "show the plan only")
	files, code, ok := parseFlags(fs, args, signUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(files) == 0 {
		return usageError(stderr, fs.Name(), signUsage, "name the files to sign")
	}
	if yes.value && dryRun.value {
		return usageError(stderr, fs.Name(), signUsage, "give --yes or --dry-run, not both")
	}
	return operator.Sign(operatorIO(stdout, stderr), operator.SignOptions{
		Repo: repo.value, Policy: pol.value, Key: key.value, OperatorSigners: opSigners.value,
		Confirm: operator.ConfirmOptions{Yes: yes.value, DryRun: dryRun.value},
		Files:   files,
	})
}
