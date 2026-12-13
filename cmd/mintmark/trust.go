package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/StudlySpud/mintmark/internal/operator"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

func init() {
	subcommands["trust"] = runTrust
}

const trustUsage = `usage: mintmark trust add-operator [--name <principal>] [--yes] --out <file> "<public key line>"

Adds an operator's public key to an operator signers file: a deploy host's pinned
/etc/mintmark/operator_signers, or the repository's .mintmark/operator_signers. Shows the key's
type and fingerprint and asks first; adding a key already there changes nothing (F58). The entry
is for the operator namespaces only, so the key is never taken for a minter key. Runbook:
docs/operator-guide.md, "Adding or retiring an operator key".`

func runTrust(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "add-operator" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
			fmt.Fprintln(stdout, trustUsage)
			return exitCannotRun
		}
		return usageError(stderr, "mintmark trust", trustUsage, "name the subcommand: add-operator")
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
	if fi, err := os.Stat(filepath.Dir(out.value)); err != nil || !fi.IsDir() {
		fmt.Fprintf(stderr, "%s: the directory of %s does not exist\n", fs.Name(), out.value)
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
