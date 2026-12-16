package main

import (
	"flag"
	"io"

	"github.com/StudlySpud/mintmark/internal/operator"
)

func init() {
	subcommands["accept"] = runAccept
}

const acceptUsage = `usage: mintmark accept [--repo <dir>] [--base <ref>] [--key <file>] [--operator-signers <file>]
                       [--reason <text>] [--yes | --dry-run] <file>

Approves one change to <file> between the base (--base, default refs/heads/main) and the working tree: a
rotation: forbidden secret given new content, or a rollback to an older receipt or seal. Shows
the identity, both content hashes and times, asks for a reason unless --reason is given, and
writes <file>.accept signed with the operator key (--key or MINTMARK_OPERATOR_KEY). Commit it
with the change. Given a minted file this change deletes (gone here, present at the base), it
approves the deletion of a rotation: forbidden secret instead, whose data becomes unreadable,
and writes .mintmark/deleted/<minted_for>/<NAME>.delete, which also retires the name on every
host that deployed it; an allowed secret needs none. Runbook: docs/operator-guide.md, "Approving a forbidden rotation".`

func runAccept(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark accept", flag.ContinueOnError)
	var repo, base, key, opSigners, reason onceString
	var yes, dryRun onceBool
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&base, "base", "the ref to compare with; default refs/heads/main")
	fs.Var(&key, "key", "the operator key, passed to ssh-keygen")
	fs.Var(&opSigners, "operator-signers", "operator keys, to name the signer")
	fs.Var(&reason, "reason", "why the change is approved, kept in the approval")
	fs.Var(&yes, "yes", "do not ask for confirmation")
	fs.Var(&dryRun, "dry-run", "show the plan only")
	files, code, ok := parseFlags(fs, args, acceptUsage, stdout, stderr)
	if !ok {
		return code
	}
	switch {
	case len(files) != 1:
		return usageError(stderr, fs.Name(), acceptUsage, "name exactly one file to approve")
	case yes.value && dryRun.value:
		return usageError(stderr, fs.Name(), acceptUsage, "give --yes or --dry-run, not both")
	case base.set && base.value == "":
		return usageError(stderr, fs.Name(), acceptUsage, "--base needs a ref, such as origin/main")
	}
	return operator.Accept(operatorIO(stdout, stderr), operator.AcceptOptions{
		Repo: repo.value, Base: base.value, Key: key.value, OperatorSigners: opSigners.value,
		Reason:  reason.value,
		Confirm: operator.ConfirmOptions{Yes: yes.value, DryRun: dryRun.value},
		File:    files[0],
	})
}
