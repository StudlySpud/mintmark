package main

import (
	"flag"
	"io"

	"github.com/StudlySpud/mintmark/internal/operator"
)

func init() {
	subcommands["index"] = runIndex
}

const indexUsage = `usage: mintmark index [--repo <dir>] [<folder> ...]

Rewrites the secrets index, mintmark.index, of each folder named, from the secret files under it,
creating it where there is none; with no folder, rewrites every index in the repository. An index
lists each secret file under its folder with its content hash, so a deploy tool that watches it
redeploys when a secret changes (F81). verify's check 11 fails when an index is out of date.
Needs no key and decrypts nothing. Reference: docs/reference/index-format.md.`

func runIndex(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark index", flag.ContinueOnError)
	var repo onceString
	fs.Var(&repo, "repo", "repository root")
	folders, code, ok := parseFlags(fs, args, indexUsage, stdout, stderr)
	if !ok {
		return code
	}
	return operator.Index(operatorIO(stdout, stderr), operator.IndexOptions{Repo: repo.value, Folders: folders})
}
