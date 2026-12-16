package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/StudlySpud/mintmark/internal/version"
)

func init() {
	subcommands["version"] = runVersion
	subcommands["--version"] = runVersionFlag
}

const versionUsage = `usage: mintmark version [--json]
       mintmark --version

Prints the version, the commit and the build date this binary was built from, and the Go
version and platform. A build that is not a release prints "devel" (or the version Go recorded)
rather than inventing one. Reads no file, environment variable or network.`

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark version", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print one JSON object")
	rest, code, ok := parseFlags(fs, args, versionUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(rest) != 0 {
		return usageError(stderr, fs.Name(), versionUsage, "version takes no arguments")
	}
	return printVersion(stdout, *asJSON)
}

func runVersionFlag(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return usageError(stderr, "mintmark --version", versionUsage, "--version takes no other flag or argument")
	}
	return printVersion(stdout, false)
}

func printVersion(w io.Writer, asJSON bool) int {
	in := version.Get()
	if asJSON {
		b, err := json.Marshal(in)
		if err != nil {
			return exitCannotRun
		}
		fmt.Fprintln(w, string(b))
		return exitOK
	}
	commit := in.Commit
	if in.Dirty {
		commit += " (modified)"
	}
	fmt.Fprintf(w, "mintmark %s\ncommit  %s\nbuilt   %s\ngo      %s %s\n", in.Version, commit, in.Date, in.Go, in.Platform)
	return exitOK
}
