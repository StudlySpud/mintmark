package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/StudlySpud/mintmark/internal/client"
	"github.com/StudlySpud/mintmark/internal/operator"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/status"
)

func init() {
	subcommands["minter-status"] = runMinterStatus
}

const minterStatusUsage = `usage: mintmark minter-status --server <url> [--policy <file>] [--sops-config <file>]
                             [--allow-http] [--ca-file <file>]

Asks the minter at <url> (GET /readyz) which policy and .sops.yaml it has loaded, and compares
them with your local files: --policy, else MINTMARK_POLICY, else the repository's
.mintmark/policy.yaml; --sops-config, else the repository's .sops.yaml. Exits 0 when both are up
to date and the minter is ready, 1 when either is out of date or the minter is not ready, and 2
when the minter cannot be reached or its answer does not parse. Plain http:// is refused except
to this machine, unless --allow-http or MINTMARK_ALLOW_HTTP=1 is given, and then warned of on
every call. --ca-file (or MINTMARK_CA_FILE) adds a private CA's certificates to those trusted.
Run it against the minter's LAN or VPN address.
Runbook: docs/operator-guide.md, "Updating the minter after a re-key".`

func runMinterStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark minter-status", flag.ContinueOnError)
	var server, pol, sops, caFile onceString
	var allowHTTP onceBool
	fs.Var(&server, "server", "the minter's URL")
	fs.Var(&pol, "policy", "the policy; default MINTMARK_POLICY, then .mintmark/policy.yaml")
	fs.Var(&sops, "sops-config", "the .sops.yaml; default the repository's")
	fs.Var(&allowHTTP, "allow-http", "allow plain http:// to another machine (or MINTMARK_ALLOW_HTTP=1)")
	fs.Var(&caFile, "ca-file", "extra CA certificates to trust, PEM (or MINTMARK_CA_FILE)")
	rest, code, ok := parseFlags(fs, args, minterStatusUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(rest) != 0 {
		return usageError(stderr, fs.Name(), minterStatusUsage, "minter-status takes no arguments")
	}
	if server.value == "" {
		return usageError(stderr, fs.Name(), minterStatusUsage, "--server is required")
	}
	u, err := client.ServerURL(server.value, allowHTTP.value, os.Getenv)
	if err != nil {
		return usageError(stderr, fs.Name(), minterStatusUsage, "%v", err)
	}
	ca := client.CAFileFrom(caFile.value, os.Getenv)
	if err := client.CheckCAFile(ca); err != nil {
		return usageError(stderr, fs.Name(), minterStatusUsage, "%v", err)
	}
	policyPath, sopsPath, err := localTrustFiles(pol.value, sops.value)
	if err != nil {
		fmt.Fprintf(stderr, "mintmark minter-status: %v\n", err)
		return exitCannotRun
	}
	if w := u.Warning("checking", statusHTTPRisk); w != "" {
		fmt.Fprintln(stderr, w)
	}
	rep, err := checkMinter(u, ca, policyPath, sopsPath)
	if err != nil {
		fmt.Fprintf(stderr, "mintmark minter-status: %v\n", err)
		return exitCannotRun
	}
	rep.Write(stdout)
	if !rep.OK() {
		return exitFailed
	}
	return exitOK
}

// statusHTTPRisk is what plain http:// costs the status commands: they send no token, so only
// the answer is at risk.
const statusHTTPRisk = "the answer is not authenticated and could be forged"

// localTrustFiles finds the operator's policy and .sops.yaml as the operator commands do; the
// repository is needed only for what the flags and MINTMARK_POLICY leave unnamed.
func localTrustFiles(pol, sops string) (string, string, error) {
	if pol == "" {
		pol = os.Getenv(operator.PolicyEnv)
	}
	if pol != "" && sops != "" {
		return pol, sops, nil
	}
	repo, err := operator.Repo("")
	if err != nil {
		return "", "", fmt.Errorf("%v: give --policy and --sops-config, or run it in the repository", err)
	}
	if pol == "" {
		pol = filepath.Join(repo, filepath.FromSlash(operator.DefaultPolicy))
	}
	if sops == "" {
		sops = filepath.Join(repo, ".sops.yaml")
	}
	return pol, sops, nil
}

// checkMinter fetches the minter's report and compares it with the local files.
func checkMinter(u *client.Server, caFile, policyPath, sopsPath string) (status.Report, error) {
	var l status.Local
	pd, err := os.ReadFile(policyPath)
	if err != nil {
		return status.Report{}, fmt.Errorf("cannot read the policy %s", policyPath)
	}
	sd, err := os.ReadFile(sopsPath)
	if err != nil {
		return status.Report{}, fmt.Errorf("cannot read .sops.yaml %s", sopsPath)
	}
	l.PolicySHA256, l.SopsSHA256 = policy.SHA256(pd), policy.SHA256(sd)
	if p, err := policy.Parse(pd); err == nil {
		l.PolicySerial = p.Serial
	}
	r, err := client.FetchReadiness(context.Background(), u, caFile)
	if err != nil {
		return status.Report{}, err
	}
	return status.Compare(r, l), nil
}
