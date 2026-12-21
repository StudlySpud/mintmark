package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/ledger"
	"github.com/StudlySpud/mintmark/internal/render"
	"github.com/StudlySpud/mintmark/internal/repopath"
)

func init() {
	subcommands["render"] = runRender
}

const renderUsage = `usage: mintmark render --dir <folder> --out <file>
                       [--service <service> [--include <sealed dotenv file> ...]]
                       [--repo <dir>] [--allowed-signers <file>] [--operator-signers <file>]
                       [--ledger <file>] [--lock-timeout <duration>] [--init-ledger] [--json]

The deploy step on a host. Verifies every secret file under --dir against the keys pinned on this
host (--allowed-signers, default /etc/mintmark/allowed_signers; --operator-signers, default
/etc/mintmark/operator_signers; never files inside the repository), checks each against the host
ledger (--ledger, default /var/lib/mintmark/ledger.json), decrypts the dotenv ones with sops,
which finds the host's age key itself, and writes them as one .env to --out, mode 0600. With
--service, only that service's minted files, plus each --include. The ledger is saved first, then
the .env: anything wrong before that writes nothing, and the previous .env and ledger stay. If only
the .env cannot be written, the ledger already records the deploy: fix the cause and render the same
revision again. --init-ledger starts a ledger on a new or rebuilt host.
Exit status: 0 rendered; 1 refused (a check, the ledger, or a name in two files); 2 could not run,
or nothing was found for a service or folder this host has never deployed.
Never prints a value. Runbooks: docs/operator-guide.md, "Deploying with render" and "A deploy was
refused".`

// Pinned trust files on a host (F58).
const (
	hostAllowedSigners  = "/etc/mintmark/allowed_signers"
	hostOperatorSigners = "/etc/mintmark/operator_signers"
)

type listValue struct{ values []string }

func (l *listValue) String() string     { return strings.Join(l.values, ",") }
func (l *listValue) Set(v string) error { l.values = append(l.values, v); return nil }

func runRender(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark render", flag.ContinueOnError)
	var dir, out, service, repo, allowed, operator, ledgerPath, lockTimeout onceString
	var initLedger, jsonOut onceBool
	var include listValue
	fs.Var(&dir, "dir", "the host's folder of secret files")
	fs.Var(&out, "out", "the .env to write")
	fs.Var(&service, "service", "render only this service's minted files")
	fs.Var(&include, "include", "a sealed dotenv secret file to add (with --service; repeatable)")
	fs.Var(&repo, "repo", "the top of the Git checkout (default: the one holding the current directory)")
	fs.Var(&allowed, "allowed-signers", "the pinned minter keys (default "+hostAllowedSigners+")")
	fs.Var(&operator, "operator-signers", "the pinned operator keys (default "+hostOperatorSigners+")")
	fs.Var(&ledgerPath, "ledger", "the host ledger (default "+ledger.DefaultPath+")")
	fs.Var(&lockTimeout, "lock-timeout", "how long to wait for the ledger's lock (default 60s, at most 10m)")
	fs.Var(&initLedger, "init-ledger", "start a ledger when there is none (a new or rebuilt host)")
	fs.Var(&jsonOut, "json", "print the outcome as JSON")
	rest, code, ok := parseFlags(fs, args, renderUsage, stdout, stderr)
	if !ok {
		return code
	}
	usageErr := func(format string, a ...any) int {
		return usageError(stderr, fs.Name(), renderUsage, format, a...)
	}
	switch {
	case len(rest) != 0:
		return usageErr("render takes no arguments")
	case dir.value == "" || out.value == "":
		return usageErr("--dir and --out are required")
	case len(include.values) > 0 && service.value == "":
		return usageErr("--include goes with --service")
	}
	timeout := render.DefaultLockTimeout
	if lockTimeout.set {
		d, err := time.ParseDuration(lockTimeout.value)
		if err != nil || d <= 0 || d > render.MaxLockTimeout {
			return usageErr("--lock-timeout is not a duration from 1s to 10m, such as 90s")
		}
		timeout = d
	}
	o := render.Options{Out: out.value, Service: service.value, AllowedSigners: orDefault(allowed, hostAllowedSigners),
		OperatorSigners: orDefault(operator, hostOperatorSigners), Ledger: orDefault(ledgerPath, ledger.DefaultPath),
		LockTimeout: timeout, InitLedger: initLedger.value}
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
	for _, f := range []string{o.AllowedSigners, o.OperatorSigners} {
		if fi, err := os.Stat(f); err != nil || !fi.Mode().IsRegular() {
			fmt.Fprintf(stderr, "%s: the pinned key file %s cannot be read: on a new host, pin the keys first (mintmark trust add,\nmintmark trust add-operator)\n", fs.Name(), f)
			return render.ExitCannotRun
		}
	}

	o.Scope = renderScope(dir.value, service.value, include.values)
	res := render.Render(context.Background(), o)
	if jsonOut.value {
		b, _ := json.Marshal(res)
		fmt.Fprintln(stdout, string(b))
		return res.Code
	}
	for _, n := range res.Notes {
		fmt.Fprintln(stderr, "note: "+n)
	}
	if res.Failure != nil {
		where := ""
		if res.Failure.Path != "" {
			where = res.Failure.Path + ": "
		}
		fmt.Fprintf(stderr, "mintmark render: %s %s%s\n", strings.ToUpper(res.Result), where, res.Failure.Detail)
		if res.Failure.Hint != "" {
			fmt.Fprintf(stderr, "  hint: %s\n", strings.ReplaceAll(res.Failure.Hint, "\n", "\n  "))
		}
		if res.LedgerSaved {
			printLedgerChanges(stdout, res)
			fmt.Fprintf(stderr, "the ledger was saved and records this deploy, but %s was not written: any previous one is unchanged\n", res.Out)
			return res.Code
		}
		fmt.Fprintln(stderr, "nothing was written: the previous .env and ledger are unchanged")
		return res.Code
	}
	for _, f := range res.Files {
		fmt.Fprintf(stdout, "  %s  %s  %s\n", f.Path, strings.Join(f.Variables, ","), f.Status)
	}
	printLedgerChanges(stdout, res)
	fmt.Fprintf(stdout, "wrote %s (%d variables)\n", res.Out, res.Variables)
	return render.ExitOK
}

// printLedgerChanges prints what a saved ledger marked absent, retired and dropped.
func printLedgerChanges(stdout io.Writer, res *render.Result) {
	for _, a := range res.Absent {
		fmt.Fprintf(stdout, "  %s  gone from the repository (kept in the ledger as absent)\n", a)
	}
	for _, n := range res.Retired {
		fmt.Fprintf(stdout, "  %s  retired by its deletion approval: the name is free\n", n)
	}
	for _, d := range res.Dropped {
		fmt.Fprintf(stdout, "  dropped an unused hand acceptance for %s (accepted %s)\n", d.Identity, d.AcceptedAt)
	}
}

// checkoutTop is --repo, which must be the top of a Git checkout, or the checkout holding the
// current directory; symlinks resolved.
func checkoutTop(repo string) (string, error) {
	d := repo
	if d == "" {
		d = "."
	}
	top, err := gitread.TopLevel(d)
	if err != nil {
		// Git's own reason, such as "detected dubious ownership" when the deploy user does not
		// own the checkout (phase 9 re-review 2, L1).
		return "", fmt.Errorf("%s is not in a Git checkout, or Git refused to read it (%v)", d, err)
	}
	t, err := filepath.EvalSymlinks(top)
	if err != nil {
		return "", err
	}
	if repo != "" {
		a, err := filepath.Abs(repo)
		if err == nil {
			a, err = filepath.EvalSymlinks(a)
		}
		if err != nil || a != t {
			return "", fmt.Errorf("--repo %s is not the top of its Git checkout (%s)", repo, t)
		}
	}
	return t, nil
}

// inCheckout turns p, relative to the current directory, into a path relative to top; it must
// exist and lie inside top.
func inCheckout(top, p string) (string, error) {
	a, err := filepath.Abs(p)
	if err == nil {
		a, err = filepath.EvalSymlinks(a)
	}
	if err != nil {
		return "", fmt.Errorf("%s does not exist", p)
	}
	rel, err := filepath.Rel(top, a)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s is outside the checkout %s", p, top)
	}
	return filepath.ToSlash(rel), nil
}

// renderScope is --dir, --service and --include as given, each quoted for a shell where needed,
// ending in a space: the start of the matching ledger accept command.
func renderScope(dir, service string, include []string) string {
	q := repopath.ShellQuote
	s := "--dir " + q(dir) + " "
	if service != "" {
		s += "--service " + q(service) + " "
		for _, inc := range include {
			s += "--include " + q(inc) + " "
		}
	}
	return s
}
