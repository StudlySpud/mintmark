package main

import (
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/StudlySpud/mintmark/internal/operator"
)

func init() {
	subcommands["seal"] = runSeal
}

const sealUsage = `usage: mintmark seal [--repo <dir>] [--key <file>] [--operator-signers <file>]
                     [--yes | --dry-run] (--all | <file> ...)
       mintmark seal --minted --since <date> [--confirm-sha256 <hash>] [--base <ref>]
                     [--repo <dir>] [--key <file>] [--operator-signers <file>] [--dry-run] <file>

Seals hand-written SOPS files: checks each as verify would, then writes and signs <file>.seal
with the operator key (--key or MINTMARK_OPERATOR_KEY). Decrypts nothing. --all seals every SOPS
file with neither a receipt nor a seal. Runbook: docs/operator-guide.md, "First setup".

--minted replaces a minted file's receipt with a minted-file seal, for when the minter's signing
key may have been copied: it keeps the receipt's host, name and rotation. --since is when the key
may have been copied (YYYY-MM-DD, the start of that day in local time, or a time with a zone such
as 2026-12-14T09:00:00+13:00; not in the future). The receipt must verify against a minter key
committed at the base (--base, default refs/heads/main), and must have reached the base, on its first-parent
history, before that time. It shows that commit and the content hash, and writes only with
--confirm-sha256 equal to it, or
after you answer yes on a terminal. Runbook: docs/operator-guide.md, "Replacing the
minter's signing key".`

func runSeal(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark seal", flag.ContinueOnError)
	var repo, key, opSigners onceString
	var all, yes, dryRun, minted onceBool
	var confirmHash, since, base onceString
	fs.Var(&repo, "repo", "repository root")
	fs.Var(&key, "key", "the operator key, passed to ssh-keygen")
	fs.Var(&opSigners, "operator-signers", "operator keys, to name the signer")
	fs.Var(&all, "all", "seal every SOPS file with neither a receipt nor a seal")
	fs.Var(&yes, "yes", "do not ask for confirmation")
	fs.Var(&dryRun, "dry-run", "show the plan only")
	fs.Var(&minted, "minted", "replace a minted file's receipt with a minted-file seal")
	fs.Var(&confirmHash, "confirm-sha256", "with --minted: the content hash you checked")
	fs.Var(&since, "since", "with --minted: when the minter's key may have been copied")
	fs.Var(&base, "base", "with --minted: the ref whose minter keys and history count; default refs/heads/main")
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
		case since.value == "":
			return usageError(stderr, fs.Name(), sealUsage, "--minted needs --since <date>: when the minter's key may have been copied")
		case base.set && base.value == "":
			return usageError(stderr, fs.Name(), sealUsage, "--base needs a ref, such as origin/main")
		}
		at, err := parseSince(since.value, time.Now(), time.Local)
		if err != nil {
			return usageError(stderr, fs.Name(), sealUsage, "%v", err)
		}
		return operator.SealMinted(operatorIO(stdout, stderr), operator.SealMintedOptions{
			Repo: repo.value, Base: base.value, Key: key.value, OperatorSigners: opSigners.value, ConfirmSHA256: confirmHash.value, Since: at,
			Confirm: operator.ConfirmOptions{Yes: yes.value, DryRun: dryRun.value}, File: files[0],
		})
	}
	if confirmHash.value != "" || since.value != "" || base.set {
		return usageError(stderr, fs.Name(), sealUsage, "--confirm-sha256, --since and --base go with --minted")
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

// parseSince reads --since: a date, meaning the start of that day in the local time zone (phase 8
// re-review R2: midnight UTC would be hours late east of UTC, the unsafe direction), or a time
// with a zone, such as 2026-12-14T09:00:00+13:00 or 2026-12-13T20:00:00Z. A time after now is
// refused: the key cannot have been copied in the future, and such a date would vouch for
// everything (re-review L1).
func parseSince(v string, now time.Time, loc *time.Location) (time.Time, error) {
	t, err := time.ParseInLocation("2006-01-02", v, loc)
	if err != nil {
		if t, err = time.Parse(time.RFC3339, v); err != nil {
			return time.Time{}, fmt.Errorf("--since %q is not a date YYYY-MM-DD or a time with a zone, such as 2026-12-14T09:00:00+13:00", v)
		}
	}
	if t.After(now) {
		return time.Time{}, fmt.Errorf("--since %s is in the future: the key cannot have been copied after now. Give the date\nyou suspect, or today's", t.UTC().Format(time.RFC3339))
	}
	return t, nil
}
