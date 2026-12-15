package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"

	"github.com/StudlySpud/mintmark/internal/operator"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/serve"
	"github.com/StudlySpud/mintmark/internal/status"
)

func init() {
	subcommands["minter-status"] = runMinterStatus
}

const minterStatusUsage = `usage: mintmark minter-status --server <url> [--policy <file>] [--sops-config <file>] [--allow-http]

Asks the minter at <url> (GET /readyz) which policy and .sops.yaml it has loaded, and compares
them with your local files: --policy, else MINTMARK_POLICY, else the repository's
.mintmark/policy.yaml; --sops-config, else the repository's .sops.yaml. Exits 0 when both are up
to date and the minter is ready, 1 when either is out of date or the minter is not ready, and 2
when the minter cannot be reached or its answer does not parse. Plain http:// is refused except
to this machine, unless --allow-http is given. Run it against the minter's LAN or VPN address.
Runbook: docs/operator-guide.md, "Updating the minter after a re-key".`

func runMinterStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark minter-status", flag.ContinueOnError)
	var server, pol, sops onceString
	var allowHTTP onceBool
	fs.Var(&server, "server", "the minter's URL")
	fs.Var(&pol, "policy", "the policy; default MINTMARK_POLICY, then .mintmark/policy.yaml")
	fs.Var(&sops, "sops-config", "the .sops.yaml; default the repository's")
	fs.Var(&allowHTTP, "allow-http", "allow plain http:// to another machine")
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
	u, err := status.CheckServerURL(server.value, allowHTTP.value)
	if err != nil {
		return usageError(stderr, fs.Name(), minterStatusUsage, "%v", err)
	}
	policyPath, sopsPath, err := localTrustFiles(pol.value, sops.value)
	if err != nil {
		fmt.Fprintf(stderr, "mintmark minter-status: %v\n", err)
		return exitCannotRun
	}
	if w := status.HTTPWarning(u); w != "" {
		fmt.Fprintln(stderr, w)
	}
	rep, err := checkMinter(u, policyPath, sopsPath)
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
func checkMinter(u *url.URL, policyPath, sopsPath string) (status.Report, error) {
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
	r, err := serve.FetchReadiness(context.Background(), u)
	if err != nil {
		return status.Report{}, err
	}
	return status.Compare(r, l), nil
}
