package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/StudlySpud/mintmark/internal/audit"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

func init() {
	subcommands["operator-key"] = runOperatorKey
}

const operatorKeyUsage = `usage: mintmark operator-key add [--data-dir <dir>] [--name <principal>] "<public key line>"
       mintmark operator-key list [--data-dir <dir>] [--json]
       mintmark operator-key remove [--data-dir <dir>] <fingerprint>

Manages the operator keys a minter trusts, in <data-dir>/operator_signers (default /data), run
inside the minter's container (F40). Runbook: docs/operator-guide.md, "Adding or retiring an
operator key".`

// defaultDataDir is the minter container's data directory (N24).
const defaultDataDir = "/data"

func runOperatorKey(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usageError(stderr, "mintmark operator-key", operatorKeyUsage, "name a subcommand: add, list or remove")
	}
	sub := args[0]
	if sub == "-h" || sub == "--help" {
		fmt.Fprintln(stdout, operatorKeyUsage)
		return exitCannotRun
	}
	if sub != "add" && sub != "list" && sub != "remove" {
		return usageError(stderr, "mintmark operator-key", operatorKeyUsage, "unknown subcommand %q", sub)
	}
	fs := flag.NewFlagSet("mintmark operator-key "+sub, flag.ContinueOnError)
	var dataDir, name onceString
	var jsonOut onceBool
	fs.Var(&dataDir, "data-dir", "the minter's data directory")
	if sub == "add" {
		fs.Var(&name, "name", "the operator's name (principal)")
	}
	if sub == "list" {
		fs.Var(&jsonOut, "json", "machine-readable output")
	}
	rest, code, ok := parseFlags(fs, args[1:], operatorKeyUsage, stdout, stderr)
	if !ok {
		return code
	}
	want := map[string]int{"add": 1, "list": 0, "remove": 1}[sub]
	if len(rest) != want {
		return usageError(stderr, fs.Name(), operatorKeyUsage, "%s takes %d argument(s), got %d (quote the public key line)", sub, want, len(rest))
	}
	if name.set {
		if err := receipt.CheckOperator(name.value); err != nil {
			return usageError(stderr, fs.Name(), operatorKeyUsage, "--name %v", err)
		}
	}
	dir := dataDir.value
	if dir == "" {
		dir = defaultDataDir
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		fmt.Fprintf(stderr, "%s: data directory %s does not exist\n", fs.Name(), dir)
		return exitCannotRun
	}
	path := filepath.Join(dir, "operator_signers")

	switch sub {
	case "add":
		res, err := signers.Add(path, rest[0], name.value)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", fs.Name(), err)
			return exitFailed
		}
		if !res.Added {
			fmt.Fprintf(stdout, "already trusted: %s key %s; nothing changed\n", res.KeyType, res.Fingerprint)
			return exitOK
		}
		fmt.Fprintf(stdout, "added %s key %s to %s\n", res.KeyType, res.Fingerprint, path)
		principal := name.value
		if principal == "" {
			principal = signers.DefaultPrincipal
		}
		recordAdmin(stderr, fs.Name(), dir, "operator_key_added", audit.F("key_name", principal), audit.F("fingerprint", res.Fingerprint),
			audit.F("source", "command"))
		return exitOK
	case "remove":
		keyName := keyNameOf(path, rest[0])
		if err := signers.Remove(path, rest[0]); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", fs.Name(), err)
			return exitFailed
		}
		fmt.Fprintf(stdout, "removed key %s from %s\n", rest[0], path)
		recordAdmin(stderr, fs.Name(), dir, "operator_key_removed", audit.F("key_name", keyName), audit.F("fingerprint", rest[0]),
			audit.F("source", "command"))
		if ss, err := signers.Load(path); err == nil && len(ss) == 0 {
			fmt.Fprintln(stderr, "warning: no operator key remains, so a minter with this data directory accepts no policy and serves nothing (F41). Add one with mintmark operator-key add.")
		}
		return exitOK
	}
	return listOperatorKeys(fs.Name(), path, jsonOut.value, stdout, stderr)
}

// keyListing is one key in operator-key list.
type keyListing struct {
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Principal   string `json:"principal"`
	Comment     string `json:"comment"`
}

func listOperatorKeys(name, path string, jsonOut bool, stdout, stderr io.Writer) int {
	ss, err := signers.Load(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return exitCannotRun
	}
	keys := []keyListing{}
	for _, s := range ss {
		keys = append(keys, keyListing{sshsig.Fingerprint(s.PublicKey), s.PublicKey.Type(), strings.Join(s.Principals, ","), s.Comment})
	}
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(keys); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", name, err)
			return exitCannotRun
		}
		return exitOK
	}
	if len(keys) == 0 {
		fmt.Fprintf(stdout, "no operator keys in %s\n", path)
		return exitOK
	}
	for _, k := range keys {
		fmt.Fprintf(stdout, "%s  %s  %s  %s\n", k.Fingerprint, k.Type, k.Principal, k.Comment)
	}
	return exitOK
}

// keyNameOf is the principal of the key with fingerprint fp in path, for the audit event of its
// removal, or "" when it cannot be read.
func keyNameOf(path, fp string) string {
	ss, err := signers.Load(path)
	if err != nil {
		return ""
	}
	for _, s := range ss {
		if sshsig.Fingerprint(s.PublicKey) == fp {
			return strings.Join(s.Principals, ",")
		}
	}
	return ""
}
