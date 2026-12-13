package main

import (
	"flag"
	"io"

	"github.com/StudlySpud/mintmark/internal/operator"
)

func init() {
	subcommands["seal"] = runSeal
}

const sealUsage = `usage: mintmark seal [--repo <dir>] [--key <file>] [--operator-signers <file>]
                     [--yes | --dry-run] (--all | <file> ...)

Seals hand-written SOPS files: checks each as verify would, then writes and signs <file>.seal
with the operator key (--key or MINTMARK_OPERATOR_KEY). Decrypts nothing. --all seals every SOPS
file with neither a receipt nor a seal. Runbook: docs/operator-guide.md, "First setup".`

func runSeal(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark seal", flag.ContinueOnError)
	var repo, key, opSigners onceString
	var all, yes, dryRun onceBool
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&key, "key", "the operator key, passed to ssh-keygen")
	fs.Var(&opSigners, "operator-signers", "operator keys, to name the signer")
	fs.Var(&all, "all", "seal every SOPS file with neither a receipt nor a seal")
	fs.Var(&yes, "yes", "do not ask for confirmation")
	fs.Var(&dryRun, "dry-run", "show the plan only")
	files, code, ok := parseFlags(fs, args, sealUsage, stdout, stderr)
	if !ok {
		return code
	}
	switch {
	case all.value && len(files) > 0:
		return usageError(stderr, fs.Name(), sealUsage, "give --all or files, not both")
	case !all.value && len(files) == 0:
		return usageError(stderr, fs.Name(), sealUsage, "name the files to seal, or give --all")
	case yes.value && dryRun.value:
		return usageError(stderr, fs.Name(), sealUsage, "give --yes or --dry-run, not both")
	}
	return operator.Seal(operatorIO(stdout, stderr), operator.SealOptions{
		Repo: repo.value, Key: key.value, OperatorSigners: opSigners.value, All: all.value,
		Confirm: operator.ConfirmOptions{Yes: yes.value, DryRun: dryRun.value},
		Files:   files,
	})
}
