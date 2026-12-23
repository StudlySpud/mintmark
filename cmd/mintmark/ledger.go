package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/StudlySpud/mintmark/internal/ledger"
	"github.com/StudlySpud/mintmark/internal/operator"
	"github.com/StudlySpud/mintmark/internal/render"
)

func init() {
	subcommands["ledger"] = runLedger
}

const ledgerUsage = `usage: mintmark ledger accept --dir <folder> [--service <service> [--include <file> ...]]
                              [--repo <dir>] [--ledger <file>]
                              [--allowed-signers <file>] [--operator-signers <file>]
                              [--yes | --dry-run] <NAME | path of a sealed file>
       mintmark ledger show [--ledger <file>] [--json]
       mintmark ledger init [--ledger <file>]

ledger accept is the break glass on a deploy host: when render refused a secret because
the host ledger forbids the change (a rotation of a rotation: forbidden secret, a rollback, a
forbidden secret turned allowed, a forbidden secret's name taken by a hand-written file), it
records that you, at this host, accept exactly the content the repository now holds. The next
render passes it once and records it as accepted by hand. It verifies the repository with the
pinned keys first, shows the secret, what the ledger holds and what would replace it, and asks
on a terminal (--yes skips; --dry-run only shows). Give the refused render's --dir, --service
and --include. The acceptance passes only the change from what the ledger holds now. A secret render would deploy anyway is
refused: there is nothing to accept. Prefer a signed approval (mintmark accept on the operator's
workstation) when there is time: it is reviewed in the repository.

ledger show prints the host ledger: each secret's identity, status, rotation, content hash and
times, and pending acceptances. Never a value.

ledger init starts an empty ledger on a new or rebuilt host, and its folder, mode 0700. Run it once,
by hand, as the deploy user, never in a deploy command: the next render records every secret as
new. A ledger already there is left alone and refused; one restored from backup needs no init.
Exit status: 0 done; 1 refused (nothing to accept, declined, or a ledger exists); 2 could not run.
Runbook: docs/operator-guide.md, "A deploy was refused".`

func runLedger(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "accept":
			return runLedgerAccept(args[1:], stdout, stderr)
		case "show":
			return runLedgerShow(args[1:], stdout, stderr)
		case "init":
			return runLedgerInit(args[1:], stdout, stderr)
		case "-h", "--help", "-help":
			fmt.Fprintln(stdout, ledgerUsage)
			return render.ExitCannotRun
		}
	}
	return usageError(stderr, "mintmark ledger", ledgerUsage, "name the subcommand: accept, show or init")
}

func runLedgerAccept(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark ledger accept", flag.ContinueOnError)
	var dir, service, repo, allowed, opSigners, ledgerPath onceString
	var yes, dryRun onceBool
	var include listValue
	fs.Var(&dir, "dir", "the host's folder of secret files, as given to render")
	fs.Var(&service, "service", "the service, as given to render")
	fs.Var(&include, "include", "a sealed dotenv file, as given to render (with --service; repeatable)")
	fs.Var(&repo, "repo", "the top of the Git checkout (default: the one holding the current directory)")
	fs.Var(&allowed, "allowed-signers", "the pinned minter keys (default "+hostAllowedSigners+")")
	fs.Var(&opSigners, "operator-signers", "the pinned operator keys (default "+hostOperatorSigners+")")
	fs.Var(&ledgerPath, "ledger", "the host ledger (default "+ledger.DefaultPath+")")
	fs.Var(&yes, "yes", "accept without asking")
	fs.Var(&dryRun, "dry-run", "show what would be accepted, change nothing")
	rest, code, ok := parseFlags(fs, args, ledgerUsage, stdout, stderr)
	if !ok {
		return code
	}
	usageErr := func(format string, a ...any) int { return usageError(stderr, fs.Name(), ledgerUsage, format, a...) }
	switch {
	case len(rest) != 1:
		return usageErr("name one secret: a minted secret's NAME, or a sealed file's path")
	case dir.value == "":
		return usageErr("--dir is required")
	case len(include.values) > 0 && service.value == "":
		return usageErr("--include goes with --service")
	case yes.value && dryRun.value:
		return usageErr("--yes and --dry-run do not go together")
	}
	o := render.Options{AllowedSigners: orDefault(allowed, hostAllowedSigners), OperatorSigners: orDefault(opSigners, hostOperatorSigners),
		Ledger: orDefault(ledgerPath, ledger.DefaultPath), Service: service.value}
	top, err := checkoutTop(repo.value)
	if err != nil {
		return usageErr("%v", err)
	}
	o.Repo = top
	if o.Dir, err = inCheckout(top, dir.value); err != nil {
		return usageErr("--dir %v", err)
	}
	for _, inc := range include.values {
		p, err := inCheckout(top, inc)
		if err != nil {
			return usageErr("--include %v", err)
		}
		o.Include = append(o.Include, p)
	}
	target := rest[0]
	if strings.ContainsAny(target, "/.") {
		if target, err = inCheckout(top, target); err != nil {
			return usageErr("%v", err)
		}
	}
	for _, f := range []string{o.AllowedSigners, o.OperatorSigners} {
		if fi, err := os.Stat(f); err != nil || !fi.Mode().IsRegular() {
			fmt.Fprintf(stderr, "%s: the pinned key file %s cannot be read\n", fs.Name(), f)
			return render.ExitCannotRun
		}
	}
	a, res := render.PrepareAccept(o, target)
	if res != nil {
		where := ""
		if res.Failure.Path != "" {
			where = res.Failure.Path + ": "
		}
		fmt.Fprintf(stderr, "%s: %s%s\n", fs.Name(), where, res.Failure.Detail)
		if res.Failure.Hint != "" {
			fmt.Fprintf(stderr, "  hint: %s\n", strings.ReplaceAll(res.Failure.Hint, "\n", "\n  "))
		}
		fmt.Fprintln(stderr, "nothing was changed")
		return res.Code
	}
	defer a.Close()
	r, s := a.Refusal, a.Secret
	fmt.Fprintf(stdout, "Refused by the ledger (%s): %s\n", r.Rule, r.Detail)
	fmt.Fprintf(stdout, "  secret:      %s (%s)\n", r.Identity, s.Path)
	if a.Old.ContentSHA256 != "" {
		fmt.Fprintf(stdout, "  ledger has:  %s  signed %s  at %s  (%s)\n", a.Old.ContentSHA256,
			a.Old.SignedAt.UTC().Format("2006-01-02T15:04:05Z"), a.Old.Path, a.Old.Status)
	}
	signed := s.SignedAt.UTC().Format("2006-01-02T15:04:05Z")
	fmt.Fprintf(stdout, "  repository:  %s  signed %s\n", r.To, signed)
	if s.Kind == "minted" {
		fmt.Fprintf(stdout, "  receipt:     minted_for %s, service %s, rotation %s\n", s.MintedFor, s.Service, s.Rotation)
	}
	var plan operator.Plan
	plan.Add("accept by hand", r.Identity, "content "+r.To)
	plan.Note("The next render deploys this content once and records it as accepted by hand.")
	io := operatorIO(stdout, stderr)
	if proceed, code := operator.Confirm(io, &plan, operator.ConfirmOptions{Yes: yes.value, DryRun: dryRun.value}); !proceed {
		return code
	}
	if err := a.Commit(); err != nil {
		fmt.Fprintf(stderr, "%s: %v\nnothing was changed\n", fs.Name(), err)
		return render.ExitCannotRun
	}
	fmt.Fprintf(stdout, "Accepted %s by hand at %s: run the deploy (mintmark render) again.\n", r.Identity, a.At().Format("2006-01-02T15:04:05Z"))
	return render.ExitOK
}

func runLedgerInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark ledger init", flag.ContinueOnError)
	var ledgerPath onceString
	fs.Var(&ledgerPath, "ledger", "the host ledger (default "+ledger.DefaultPath+")")
	rest, code, ok := parseFlags(fs, args, ledgerUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(rest) != 0 {
		return usageError(stderr, fs.Name(), ledgerUsage, "ledger init takes no arguments")
	}
	p := orDefault(ledgerPath, ledger.DefaultPath)
	fail := func(code int, format string, a ...any) int {
		fmt.Fprintf(stderr, "%s: %s\n", fs.Name(), fmt.Sprintf(format, a...))
		return code
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fail(render.ExitCannotRun, "cannot create the ledger's folder: %v", err)
	}
	lock, err := ledger.TakeLock(p, render.DefaultLockTimeout)
	if err != nil {
		return fail(render.ExitCannotRun, "%v", err)
	}
	defer lock.Unlock()
	if _, err := os.Lstat(p); err == nil {
		return fail(render.ExitRefused, "there is already a ledger at %s; nothing was changed", p)
	} else if !errors.Is(err, iofs.ErrNotExist) {
		return fail(render.ExitCannotRun, "%v", err)
	}
	if err := ledger.Write(p, &ledger.Ledger{}); err != nil {
		return fail(render.ExitCannotRun, "cannot write the ledger: %v", err)
	}
	fmt.Fprintf(stdout, "Started an empty ledger at %s. The next render records every secret as new.\n", p)
	return render.ExitOK
}

func runLedgerShow(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark ledger show", flag.ContinueOnError)
	var ledgerPath onceString
	var jsonOut onceBool
	fs.Var(&ledgerPath, "ledger", "the host ledger (default "+ledger.DefaultPath+")")
	fs.Var(&jsonOut, "json", "print the ledger file's JSON")
	rest, code, ok := parseFlags(fs, args, ledgerUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(rest) != 0 {
		return usageError(stderr, fs.Name(), ledgerUsage, "ledger show takes no arguments")
	}
	l, err := ledger.Load(orDefault(ledgerPath, ledger.DefaultPath))
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", fs.Name(), err)
		return render.ExitCannotRun
	}
	if jsonOut.value {
		stdout.Write(l.Marshal())
		return render.ExitOK
	}
	const t = "2006-01-02T15:04:05Z"
	if len(l.Entries) == 0 {
		fmt.Fprintln(stdout, "The ledger is empty.")
	}
	for _, e := range l.Entries {
		head := e.Kind + " " + e.Identity()
		if e.Kind == ledger.KindMinted {
			head += fmt.Sprintf(" (rotation %s, service %s, minted_for %s)", e.Rotation, e.Service, e.MintedFor)
		}
		fmt.Fprintln(stdout, head)
		fmt.Fprintf(stdout, "  status %s since %s, accepted: %s\n", e.Status, e.ChangedAt.UTC().Format(t), e.How)
		fmt.Fprintf(stdout, "  content %s, signed %s (newest deployed %s)\n", e.ContentSHA256, e.SignedAt.UTC().Format(t), e.NewestSignedAt.UTC().Format(t))
		fmt.Fprintf(stdout, "  path %s\n", e.Path)
	}
	for _, p := range l.AcceptedByHand {
		fmt.Fprintf(stdout, "pending: %s accepted by hand at %s for content %s\n", p.Identity, p.AcceptedAt.UTC().Format(t), p.ToSHA256)
	}
	return render.ExitOK
}
