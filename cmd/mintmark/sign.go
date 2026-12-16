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
                     [--yes | --dry-run] ([--all-seals] [--all-approvals] | <file> ...)

Signs the policy and .sops.yaml with the operator key (--key or MINTMARK_OPERATOR_KEY), after
policy check passes, and re-signs seals and approvals: each keeps its body, only its signature
and sealed_by or accepted_by change, and one whose current signature does not verify is refused.
--all-seals re-signs every seal in the repository, --all-approvals every approval and deletion approval. Runbooks: docs/operator-guide.md,
"First setup" and "Replacing an operator key".`

func runSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark sign", flag.ContinueOnError)
	var repo, pol, key, opSigners onceString
	var yes, dryRun, allSeals, allApprovals onceBool
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&pol, "policy", "the policy file")
	fs.Var(&key, "key", "the operator key, passed to ssh-keygen")
	fs.Var(&opSigners, "operator-signers", "operator keys, to name the signer")
	fs.Var(&allSeals, "all-seals", "re-sign every seal in the repository")
	fs.Var(&allApprovals, "all-approvals", "re-sign every approval in the repository")
	fs.Var(&yes, "yes", "do not ask for confirmation")
	fs.Var(&dryRun, "dry-run", "show the plan only")
	files, code, ok := parseFlags(fs, args, signUsage, stdout, stderr)
	if !ok {
		return code
	}
	switch {
	case (allSeals.value || allApprovals.value) && len(files) > 0:
		return usageError(stderr, fs.Name(), signUsage, "give --all-seals or --all-approvals, or files, not both")
	case !allSeals.value && !allApprovals.value && len(files) == 0:
		return usageError(stderr, fs.Name(), signUsage, "name the files to sign, or give --all-seals or --all-approvals")
	}
	if yes.value && dryRun.value {
		return usageError(stderr, fs.Name(), signUsage, "give --yes or --dry-run, not both")
	}
	return operator.Sign(operatorIO(stdout, stderr), operator.SignOptions{
		Repo: repo.value, Policy: pol.value, Key: key.value, OperatorSigners: opSigners.value,
		Confirm:  operator.ConfirmOptions{Yes: yes.value, DryRun: dryRun.value},
		AllSeals: allSeals.value, AllApprovals: allApprovals.value,
		Files: files,
	})
}
