package main

import (
	"flag"
	"io"

	"github.com/StudlySpud/mintmark/internal/operator"
)

func init() {
	subcommands["policy"] = runPolicy
}

const policyUsage = `usage: mintmark policy check [--repo <dir>] [--policy <file>] [--sops-config <file>]
                            [--operator-signers <file> | --data-dir <dir>]

Checks the policy (default .mintmark/policy.yaml, or MINTMARK_POLICY) against .sops.yaml, and
with operator keys its and .sops.yaml's signatures. Runbook: docs/operator-guide.md, "First setup".`

func runPolicy(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
			io.WriteString(stdout, policyUsage+"\n")
			return exitCannotRun
		}
		return usageError(stderr, "mintmark policy", policyUsage, "the only subcommand is check")
	}
	fs := flag.NewFlagSet("mintmark policy check", flag.ContinueOnError)
	var repo, pol, sops, opSigners, dataDir onceString
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&pol, "policy", "the policy file")
	fs.Var(&sops, "sops-config", "the .sops.yaml to check against")
	fs.Var(&opSigners, "operator-signers", "operator keys to check the signatures with")
	fs.Var(&dataDir, "data-dir", "a minter data directory holding operator_signers")
	rest, code, ok := parseFlags(fs, args[1:], policyUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(rest) > 0 {
		return usageError(stderr, fs.Name(), policyUsage, "unexpected argument %s", rest[0])
	}
	if opSigners.set && dataDir.set {
		return usageError(stderr, fs.Name(), policyUsage, "give --operator-signers or --data-dir, not both")
	}
	return operator.PolicyCheck(operatorIO(stdout, stderr), operator.PolicyCheckOptions{
		Repo: repo.value, Policy: pol.value, SopsConfig: sops.value,
		OperatorSigners: opSigners.value, DataDir: dataDir.value,
	})
}
