package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/StudlySpud/mintmark/internal/runbook"
	"io"
	fs2 "io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/StudlySpud/mintmark/internal/client"
	"github.com/StudlySpud/mintmark/internal/operator"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

func init() {
	subcommands["trust"] = runTrust
}

const trustUsage = `usage: mintmark trust add --server <url> --out <file> [--fingerprint <SHA256:...>]
                         [--ca-file <file>] [--allow-http] [--dry-run]
       mintmark trust add-operator [--name <principal>] [--yes] --out <file> "<public key line>"

trust add pins a minter's signing key on a deploy host: it fetches the key from the minter
(GET /v1/signing-key, no token), shows its name and fingerprint, and appends the minter's
allowed_signers line to --out (the host's /etc/mintmark/allowed_signers) once --fingerprint
equals the fingerprint, or once you answer yes on a terminal. Compare the fingerprint with
mintmark signing-key show run on the minter's own host. The same line already there is nothing
to do (exit 0); the key in another line, or its name used by another key, is refused. The file
keeps its owner, group and mode; a symbolic link is refused. Plain http:// is refused except to
this machine, unless --allow-http or MINTMARK_ALLOW_HTTP=1 is given, and then warned of;
--ca-file (or MINTMARK_CA_FILE) adds a private CA's certificates. Exit status: 0 added, already
there, or the dry run passed; 1 refused; 2 could not run. Runbook: docs/operator-guide.md, "Adding a host".

trust add-operator adds an operator's public key to an operator signers file: a deploy host's pinned
/etc/mintmark/operator_signers, or the repository's .mintmark/operator_signers. Shows the key's
type and fingerprint and asks first; adding a key already there changes nothing. The entry
is for the operator namespaces only, so the key is never taken for a minter key. Both commands
make .mintmark at the top of a Git checkout when it is missing. Runbook:
docs/operator-guide.md, "Adding or retiring an operator key".`

func runTrust(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "add" {
		return runTrustAdd(args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "add-operator" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
			fmt.Fprintln(stdout, trustUsage)
			return exitCannotRun
		}
		return usageError(stderr, "mintmark trust", trustUsage, "name the subcommand: add or add-operator")
	}
	fs := flag.NewFlagSet("mintmark trust add-operator", flag.ContinueOnError)
	var out, name onceString
	var yes onceBool
	fs.Var(&out, "out", "the operator signers file to add to")
	fs.Var(&name, "name", "the operator's name (principal)")
	fs.Var(&yes, "yes", "do not ask for confirmation")
	rest, code, ok := parseFlags(fs, args[1:], trustUsage, stdout, stderr)
	if !ok {
		return code
	}
	switch {
	case len(rest) != 1:
		return usageError(stderr, fs.Name(), trustUsage, "give exactly one public key line, quoted")
	case out.value == "":
		return usageError(stderr, fs.Name(), trustUsage, "give the file to add to with --out")
	}
	if name.set {
		if err := receipt.CheckOperator(name.value); err != nil {
			return usageError(stderr, fs.Name(), trustUsage, "--name %v", err)
		}
	}
	makeDir, err := signersFolder(out.value)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", fs.Name(), err)
		return exitCannotRun
	}
	key, _, err := signers.ParsePublicKey(rest[0])
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", fs.Name(), err)
		return exitFailed // refused, as operator-key add refuses it
	}
	fp := sshsig.Fingerprint(key)
	if ss, err := signers.Load(out.value); err == nil {
		for _, s := range ss {
			if bytes.Equal(s.PublicKey.Marshal(), key.Marshal()) {
				fmt.Fprintf(stdout, "already trusted: %s key %s in %s; nothing changed\n", key.Type(), fp, out.value)
				return exitOK
			}
		}
	}
	principal := name.value
	if principal == "" {
		principal = signers.DefaultPrincipal
	}
	fmt.Fprintf(stdout, "operator key: %s %s, named %s\n", key.Type(), fp, principal)
	io := operatorIO(stdout, stderr)
	var plan operator.Plan
	plan.Add("trust", out.value, "for the operator namespaces only, never as a minter key")
	if proceed, code := operator.Confirm(io, &plan, operator.ConfirmOptions{Yes: yes.value}); !proceed {
		return code
	}
	if makeDir {
		if err := os.Mkdir(filepath.Dir(out.value), 0o755); err != nil && !errors.Is(err, fs2.ErrExist) {
			fmt.Fprintf(stderr, "%s: %v\n", fs.Name(), err)
			return exitCannotRun
		}
	}
	res, err := signers.Add(out.value, rest[0], name.value)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", fs.Name(), err)
		return exitFailed
	}
	if res.Added {
		fmt.Fprintf(stdout, "added %s key %s to %s\n", res.KeyType, res.Fingerprint, out.value)
	}
	return exitOK
}

// runTrustAdd is mintmark trust add (F58, contract trust-add.md, research R13).
func runTrustAdd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark trust add", flag.ContinueOnError)
	var server, out, fingerprint, caFile onceString
	var allowHTTP, dryRun onceBool
	fs.Var(&server, "server", "the minter's URL")
	fs.Var(&out, "out", "the allowed_signers file to add to")
	fs.Var(&fingerprint, "fingerprint", "the key's expected fingerprint, SHA256:...")
	fs.Var(&caFile, "ca-file", "extra CA certificates to trust, PEM (or MINTMARK_CA_FILE)")
	fs.Var(&allowHTTP, "allow-http", "allow plain http:// to another machine (or MINTMARK_ALLOW_HTTP=1)")
	fs.Var(&dryRun, "dry-run", "show what would be added; change nothing")
	rest, code, ok := parseFlags(fs, args, trustUsage, stdout, stderr)
	if !ok {
		return code
	}
	switch {
	case len(rest) != 0:
		return usageError(stderr, fs.Name(), trustUsage, "trust add takes no arguments")
	case server.value == "":
		return usageError(stderr, fs.Name(), trustUsage, "--server is required")
	case out.value == "":
		return usageError(stderr, fs.Name(), trustUsage, "give the file to add to with --out")
	case fingerprint.set && !fingerprintRule.MatchString(fingerprint.value):
		return usageError(stderr, fs.Name(), trustUsage, "--fingerprint is not SHA256: and 43 base64 characters, as ssh-keygen -l prints it")
	}
	fail := func(code int, format string, a ...any) int {
		fmt.Fprintf(stderr, "%s: %s\n", fs.Name(), fmt.Sprintf(format, a...))
		return code
	}
	u, err := client.ServerURL(server.value, allowHTTP.value, os.Getenv)
	if err != nil {
		return usageError(stderr, fs.Name(), trustUsage, "%v", err)
	}
	ca := client.CAFileFrom(caFile.value, os.Getenv)
	if err := client.CheckCAFile(ca); err != nil {
		return usageError(stderr, fs.Name(), trustUsage, "%v", err)
	}
	makeDir, err := signersFolder(out.value)
	if err != nil {
		return fail(exitCannotRun, "%v", err)
	}
	existing, data, mode, err := readSigners(out.value)
	if err != nil {
		return fail(exitCannotRun, "%v; nothing was written", err)
	}
	io := operatorIO(stdout, stderr)
	if !fingerprint.set && !dryRun.value && !io.IsTerminal() {
		return fail(exitCannotRun, "no terminal to ask on: give --fingerprint with the fingerprint mintmark signing-key show\nprints on the minter's host. Nothing was written")
	}
	if w := u.Warning("fetching the signing key from", "the key is not authenticated and could be forged: compare its fingerprint"); w != "" {
		fmt.Fprintln(stderr, w)
	}
	c, err := client.NewCaller(u, ca, "")
	if err != nil {
		return fail(exitCannotRun, "%v", err)
	}
	mk, err := c.SigningKey(context.Background())
	if err != nil {
		return fail(exitCannotRun, "%v; nothing was written", err)
	}
	fmt.Fprintf(stdout, "minter: %s\nkey: %s %s\n", mk.Name, mk.Key.Type(), mk.Fingerprint)
	fmt.Fprintln(stdout, "check these match mintmark signing-key show run on the minter's own host")
	if fingerprint.set && fingerprint.value != mk.Fingerprint {
		return fail(exitFailed, "the minter's key is %s, not the --fingerprint given (%s): it may not be\nthe minter you meant, or something between you and it changed the answer. Nothing was written", mk.Fingerprint, fingerprint.value)
	}
	for _, l := range strings.Split(string(data), "\n") {
		if strings.TrimRight(l, " \t") == mk.Line {
			fmt.Fprintf(stdout, "already pinned: the minter %s's key %s is in %s as this line; nothing to do\n", mk.Name, mk.Fingerprint, out.value)
			return exitOK
		}
	}
	for _, s := range existing {
		switch {
		case bytes.Equal(s.PublicKey.Marshal(), mk.Key.Marshal()):
			return fail(exitFailed, "this key is already in %s (line %d), but not as the line the minter gives\n(%s): fix that line by hand. Nothing was written", out.value, s.Line, mk.Line)
		case s.HasPrincipal(mk.Name):
			return fail(exitFailed, "the name %s is already used in %s (line %d) by another key, %s: a replaced\nsigning key is retired by its runbook first (%s). Nothing was written", mk.Name, out.value, s.Line, sshsig.Fingerprint(s.PublicKey), runbook.Ref(runbook.ReplacingSigningKey))
		}
	}
	var plan operator.Plan
	plan.Add("trust", out.value, "the minter "+mk.Name+"'s key, for receipts (mintmark/v1) only")
	if proceed, code := operator.Confirm(io, &plan, operator.ConfirmOptions{Yes: fingerprint.set, DryRun: dryRun.value}); !proceed {
		return code
	}
	// The file may have changed while the key was fetched or the operator was asked: writing now
	// would lose that change (phase 4 review L2).
	if trustBeforeWrite != nil {
		trustBeforeWrite()
	}
	if _, now, _, err := readSigners(out.value); err != nil || !bytes.Equal(now, data) {
		return fail(exitCannotRun, "%s changed while waiting; nothing was written: run again", out.value)
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	data = append(data, mk.Line+"\n"...)
	if _, err := sshsig.ParseAllowedSigners(data); err != nil {
		return fail(exitCannotRun, "the new line does not parse (%v); nothing was written", err)
	}
	if makeDir {
		if err := os.Mkdir(filepath.Dir(out.value), 0o755); err != nil && !errors.Is(err, fs2.ErrExist) {
			return fail(exitCannotRun, "%v", err)
		}
	}
	if err := signers.WriteAtomic(out.value, data, mode); err != nil {
		return fail(exitCannotRun, "cannot write %s: %v", out.value, err)
	}
	fmt.Fprintf(stdout, "added the minter %s's key %s to %s\n", mk.Name, mk.Fingerprint, out.value)
	return exitOK
}

// signersFolder checks that the folder of out exists. A missing .mintmark at the top of a Git
// checkout is made when the file is written (true); any other missing folder is an error saying
// how to make it.
func signersFolder(out string) (bool, error) {
	dir := filepath.Dir(out)
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
		return false, nil
	}
	if filepath.Base(dir) == ".mintmark" {
		_, atTop := os.Stat(filepath.Join(filepath.Dir(dir), ".git"))
		_, exists := os.Lstat(dir)
		if atTop == nil && errors.Is(exists, fs2.ErrNotExist) {
			return true, nil
		}
		return false, fmt.Errorf("the directory of %s does not exist: run this at the top of your repository,\nwhere .mintmark belongs. Nothing was written", out)
	}
	return false, fmt.Errorf("the directory of %s does not exist: make it first (mkdir -p %s). Nothing was written", out, dir)
}

// trustBeforeWrite, when a test sets it, runs just before trust add re-reads the file to write.
var trustBeforeWrite func()

// fingerprintRule is an SSH key fingerprint as ssh-keygen -l prints it.
var fingerprintRule = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// readSigners parses an existing allowed_signers file and returns its bytes and mode, to keep; a
// missing file is empty, mode 0644. A file that does not parse is never rewritten.
func readSigners(path string) ([]sshsig.Signer, []byte, fs2.FileMode, error) {
	data, err := readFileBounded(path, sshsig.MaxAllowedSignersSize)
	if err != nil {
		if _, serr := os.Lstat(path); errors.Is(serr, fs2.ErrNotExist) {
			return nil, nil, 0o644, nil
		}
		return nil, nil, 0, fmt.Errorf("%s %v", path, err)
	}
	ss, err := sshsig.ParseAllowedSigners(data)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%s: %v; fix it by hand", path, err)
	}
	mode := fs2.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	return ss, data, mode, nil
}
