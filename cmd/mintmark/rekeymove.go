package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/StudlySpud/mintmark/internal/client"
	"github.com/StudlySpud/mintmark/internal/operator"
	"github.com/StudlySpud/mintmark/internal/status"
)

func init() {
	subcommands["edit"] = runEdit
	subcommands["rekey"] = runRekey
	subcommands["move"] = runMove
}

const editUsage = `usage: mintmark edit [--repo <dir>] [--key <file>] [--operator-signers <file>] [--dry-run] <file>

Edits a hand-written SOPS file with sops edit, then seals it again with the operator key (--key
or MINTMARK_OPERATOR_KEY). A new path is created with the recipients .sops.yaml gives it. Needs a
terminal, except with --dry-run, which shows what it would do and runs nothing; sops finds your
age key itself. Minted files are refused: use mintmark mint --replace.
Runbook: docs/operator-guide.md, "Editing a hand-written secret".`

const rekeyUsage = `usage: mintmark rekey [--repo <dir>] [--policy <file>] [--key <file>] [--operator-signers <file>]
                      [--server <url> [--allow-http] [--ca-file <file>]] [--yes | --dry-run]

After .sops.yaml (and, for an inline host, the policy) is edited: runs policy check, shows per
host the recipients added and removed, signs what changed, runs sops updatekeys on exactly the
files whose recipients differ, re-seals sealed files that are not dotenv, and runs verify. Safe
to run again. With --server, ends by asking that minter whether it has loaded the files, as
mintmark minter-status does (--allow-http, MINTMARK_ALLOW_HTTP and --ca-file as there); a
minter that does not answer is a warning only. Runbooks:
docs/operator-guide.md, "Adding a host", "Rebuilding a host" and "Updating the minter after a
re-key".`

const moveUsage = `usage: mintmark move [--repo <dir>] [--policy <file> | --path-template <tmpl>] [--key <file>]
                     [--operator-signers <file>] [--yes | --dry-run] <source> --to <host>

Moves a secret file, or a directory of them, to <host>: each goes to the path the path template
gives, with its receipt, seal or approval unchanged, re-keyed for <host>. Sealed files that are
not dotenv are re-sealed. Safe to run again. Runbook: docs/operator-guide.md, "Moving a service".`

func runEdit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark edit", flag.ContinueOnError)
	var repo, key, opSigners onceString
	var dryRun onceBool
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&key, "key", "the operator key, passed to ssh-keygen")
	fs.Var(&opSigners, "operator-signers", "operator keys, to name the signer")
	fs.Var(&dryRun, "dry-run", "show what would be edited and sealed, run nothing")
	files, code, ok := parseFlags(fs, args, editUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(files) != 1 {
		return usageError(stderr, fs.Name(), editUsage, "name exactly one file to edit")
	}
	return operator.Edit(operatorIO(stdout, stderr), operator.EditOptions{
		Repo: repo.value, Key: key.value, OperatorSigners: opSigners.value, File: files[0], DryRun: dryRun.value,
	})
}

func runRekey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark rekey", flag.ContinueOnError)
	var repo, pol, key, opSigners, server, caFile onceString
	var yes, dryRun, allowHTTP onceBool
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&pol, "policy", "the policy; default MINTMARK_POLICY, then .mintmark/policy.yaml")
	fs.Var(&key, "key", "the operator key, passed to ssh-keygen")
	fs.Var(&opSigners, "operator-signers", "operator keys, to name the signer")
	fs.Var(&server, "server", "the minter's URL, to check what it has loaded at the end")
	fs.Var(&allowHTTP, "allow-http", "with --server, allow plain http:// to another machine (or MINTMARK_ALLOW_HTTP=1)")
	fs.Var(&caFile, "ca-file", "with --server, extra CA certificates to trust, PEM (or MINTMARK_CA_FILE)")
	fs.Var(&yes, "yes", "do not ask for confirmation")
	fs.Var(&dryRun, "dry-run", "show the plan only")
	rest, code, ok := parseFlags(fs, args, rekeyUsage, stdout, stderr)
	if !ok {
		return code
	}
	switch {
	case len(rest) > 0:
		return usageError(stderr, fs.Name(), rekeyUsage, "rekey takes no arguments: it re-keys every file whose recipients differ")
	case yes.value && dryRun.value:
		return usageError(stderr, fs.Name(), rekeyUsage, "give --yes or --dry-run, not both")
	case allowHTTP.value && server.value == "":
		return usageError(stderr, fs.Name(), rekeyUsage, "--allow-http goes with --server")
	case caFile.value != "" && server.value == "":
		return usageError(stderr, fs.Name(), rekeyUsage, "--ca-file goes with --server")
	}
	o := operator.RekeyOptions{
		Repo: repo.value, Policy: pol.value, Key: key.value, OperatorSigners: opSigners.value,
		Confirm: operator.ConfirmOptions{Yes: yes.value, DryRun: dryRun.value},
	}
	if server.value != "" {
		u, err := client.ServerURL(server.value, allowHTTP.value, os.Getenv)
		if err != nil {
			return usageError(stderr, fs.Name(), rekeyUsage, "%v", err)
		}
		ca := client.CAFileFrom(caFile.value, os.Getenv)
		if err := client.CheckCAFile(ca); err != nil {
			return usageError(stderr, fs.Name(), rekeyUsage, "%v", err)
		}
		o.CheckMinter = func(policyPath, sopsPath string) (status.Report, error) {
			if w := u.Warning("checking", statusHTTPRisk); w != "" {
				fmt.Fprintln(stderr, w)
			}
			return checkMinter(u, ca, policyPath, sopsPath)
		}
	}
	return operator.Rekey(operatorIO(stdout, stderr), o)
}

func runMove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark move", flag.ContinueOnError)
	var repo, pol, tmpl, key, opSigners, to onceString
	var yes, dryRun onceBool
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&pol, "policy", "the policy; default MINTMARK_POLICY, then .mintmark/policy.yaml")
	fs.Var(&tmpl, "path-template", "the path template, in place of the policy's")
	fs.Var(&key, "key", "the operator key, passed to ssh-keygen")
	fs.Var(&opSigners, "operator-signers", "operator keys, to name the signer")
	fs.Var(&to, "to", "the destination host")
	fs.Var(&yes, "yes", "do not ask for confirmation")
	fs.Var(&dryRun, "dry-run", "show the plan only")
	// The contract's form is <source> --to <host>: let --to <host> follow the source.
	if n := len(args); n >= 3 && args[n-2] == "--to" && !strings.HasPrefix(args[n-3], "-") {
		args = append(append(append([]string{}, args[:n-3]...), args[n-2:]...), args[n-3])
	}
	rest, code, ok := parseFlags(fs, args, moveUsage, stdout, stderr)
	if !ok {
		return code
	}
	switch {
	case len(rest) != 1:
		return usageError(stderr, fs.Name(), moveUsage, "name exactly one source: a secret file or a directory")
	case to.value == "":
		return usageError(stderr, fs.Name(), moveUsage, "give the destination host with --to")
	case pol.set && tmpl.set:
		return usageError(stderr, fs.Name(), moveUsage, "give --policy or --path-template, not both")
	case yes.value && dryRun.value:
		return usageError(stderr, fs.Name(), moveUsage, "give --yes or --dry-run, not both")
	}
	return operator.Move(operatorIO(stdout, stderr), operator.MoveOptions{
		Repo: repo.value, Policy: pol.value, PathTemplate: tmpl.value, Key: key.value,
		OperatorSigners: opSigners.value, Source: rest[0], To: to.value,
		Confirm: operator.ConfirmOptions{Yes: yes.value, DryRun: dryRun.value},
	})
}
