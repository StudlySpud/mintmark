package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/StudlySpud/mintmark/internal/runbook"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/StudlySpud/mintmark/internal/audit"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/serve"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

func init() {
	subcommands["operator-key"] = runOperatorKey
}

const operatorKeyUsage = `usage: mintmark operator-key add [--data-dir <dir>] [--name <principal>] "<public key line>"
       mintmark operator-key list [--data-dir <dir>] [--json]
       mintmark operator-key remove [--data-dir <dir>] [--policy <file>] <fingerprint>

Manages the operator keys a minter trusts, in <data-dir>/operator_signers (default /data), run
inside the minter's container. Runbook: docs/operator-guide.md, "Adding or retiring an
operator key".

remove warns when the key signed the policy in force (--policy, or by default the minter's
/config/policy.yaml and /repo/.mintmark/policy.yaml where present): the minter then stops
minting within 30 seconds until a policy signed by another trusted key is deployed.`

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
	var dataDir, name, policyPath onceString
	var jsonOut onceBool
	fs.Var(&dataDir, "data-dir", "the minter's data directory")
	if sub == "add" {
		fs.Var(&name, "name", "the operator's name (principal)")
	}
	if sub == "remove" {
		fs.Var(&policyPath, "policy", "the signed policy the minter serves, to warn if this key signed it")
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
		warnIfPolicySigner(stderr, rest[0], policyPath)
		if ss, err := signers.Load(path); err == nil && len(ss) == 0 {
			fmt.Fprintln(stderr, "warning: no operator key remains, so a minter with this data directory accepts no policy and serves nothing. Add one with mintmark operator-key add.")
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

// policyCandidates are where the minter's policy usually is, checked by operator-key remove
// when --policy is not given: serve's default, and the repository mount of product spec 7.4.
var policyCandidates = []string{serve.DefaultPolicy, "/repo/.mintmark/policy.yaml"}

// warnIfPolicySigner warns when the key with fingerprint fp signed the policy in force, since
// removing it makes the minter refuse every mint within one reload check (F41, FR-009). The
// signature names its own public key, so no verification is needed for a warning. A policy
// named with --policy that cannot be checked is reported; a missing default is not.
func warnIfPolicySigner(stderr io.Writer, fp string, policyPath onceString) {
	paths := policyCandidates
	if policyPath.set {
		paths = []string{policyPath.value}
	}
	for _, p := range paths {
		signer, err := policySignerOf(p)
		if err != nil {
			if policyPath.set {
				fmt.Fprintf(stderr, "warning: cannot check whether this key signed %s: %v\n", p, err)
			}
			continue
		}
		if signer == fp {
			fmt.Fprintf(stderr, "warning: this key signed the policy in force (%s); the minter will stop minting within 30 seconds until a policy signed by another trusted key is deployed. %s\n", p, runbook.See(runbook.AddingOrRetiringOperator))
			return
		}
	}
}

// policySignerOf is the fingerprint of the key in the signature of the policy at path.
func policySignerOf(path string) (string, error) {
	f, err := os.Open(path + ".sig")
	if err != nil {
		return "", err
	}
	defer f.Close()
	armored, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return "", err
	}
	blob, err := sshsig.Unarmor(armored)
	if err != nil {
		return "", err
	}
	sig, err := sshsig.ParseSignature(blob)
	if err != nil {
		return "", err
	}
	return sshsig.Fingerprint(sig.PublicKey), nil
}
