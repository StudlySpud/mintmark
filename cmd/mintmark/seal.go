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
       mintmark seal --minted [--confirm-sha256 <hash>] [--repo <dir>] [--key <file>]
                     [--operator-signers <file>] [--dry-run] <file>

Seals hand-written SOPS files: checks each as verify would, then writes and signs <file>.seal
with the operator key (--key or MINTMARK_OPERATOR_KEY). Decrypts nothing. --all seals every SOPS
file with neither a receipt nor a seal. Runbook: docs/operator-guide.md, "First setup".

--minted replaces a minted file's receipt with a minted-file seal, for when the minter's signing
key may have been copied: it keeps the receipt's host, name and rotation. It shows the content
hash to compare with a record from before the copy, and writes only with --confirm-sha256 equal
to it, or after you answer yes on a terminal. Runbook: docs/operator-guide.md, "Replacing the
minter's signing key".`

func runSeal(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark seal", flag.ContinueOnError)
	var repo, key, opSigners onceString
	var all, yes, dryRun, minted onceBool
	var confirmHash onceString
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&key, "key", "the operator key, passed to ssh-keygen")
	fs.Var(&opSigners, "operator-signers", "operator keys, to name the signer")
	fs.Var(&all, "all", "seal every SOPS file with neither a receipt nor a seal")
	fs.Var(&yes, "yes", "do not ask for confirmation")
	fs.Var(&dryRun, "dry-run", "show the plan only")
	fs.Var(&minted, "minted", "replace a minted file's receipt with a minted-file seal")
	fs.Var(&confirmHash, "confirm-sha256", "with --minted: the content hash you checked")
	files, code, ok := parseFlags(fs, args, sealUsage, stdout, stderr)
	if !ok {
		return code
	}
	if minted.value {
		switch {
		case all.value || len(files) != 1:
			return usageError(stderr, fs.Name(), sealUsage, "--minted takes exactly one file")
		case yes.value && dryRun.value:
			return usageError(stderr, fs.Name(), sealUsage, "give --yes or --dry-run, not both")
		}
		return operator.SealMinted(operatorIO(stdout, stderr), operator.SealMintedOptions{
			Repo: repo.value, Key: key.value, OperatorSigners: opSigners.value, ConfirmSHA256: confirmHash.value,
			Confirm: operator.ConfirmOptions{Yes: yes.value, DryRun: dryRun.value}, File: files[0],
		})
	}
	if confirmHash.value != "" {
		return usageError(stderr, fs.Name(), sealUsage, "--confirm-sha256 goes with --minted")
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
