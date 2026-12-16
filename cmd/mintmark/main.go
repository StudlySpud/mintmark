// Command mintmark mints random secrets encrypted to a host's SOPS age recipients, signs a
// receipt for each, and verifies them. See docs/how-it-works.md.
package main

import (
	"fmt"
	"io"
	"os"
)

// Exit statuses shared by every subcommand (specs/001-receipt-verify-ci/contracts/verify-cli.md).
const (
	exitOK        = 0
	exitFailed    = 1
	exitCannotRun = 2
)

// subcommands maps a subcommand name to its entry point. Each receives the arguments after its
// name and returns an exit status. Each registers itself in an init function.
var subcommands = map[string]func(args []string, stdout, stderr io.Writer) int{}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitCannotRun
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
		usage(stdout)
		return exitOK
	}
	cmd, ok := subcommands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "mintmark: unknown command %q\n", args[0])
		usage(stderr)
		return exitCannotRun
	}
	return cmd(args[1:], stdout, stderr)
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `usage: mintmark <command> [arguments]

Agents:          mint
Anyone:          version (or --version)
The minter:      serve, healthcheck, minter-status, signing-key show, operator-key, token
CI and hosts:    verify, trust, index, render, ledger
The operator:    policy check, sign, seal, accept, edit, rekey, move

Run mintmark <command> --help for a command's flags. With no command, nothing starts.
Documentation: https://github.com/StudlySpud/mintmark (start with docs/getting-started.md).`)
}
